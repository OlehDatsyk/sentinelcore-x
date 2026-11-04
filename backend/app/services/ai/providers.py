"""Concrete AI providers. To add one: subclass AIProvider and register it in PROVIDERS."""
from __future__ import annotations

import logging

import anthropic
import httpx

from .base import AIError, AIProvider, Completion

logger = logging.getLogger("sentinelcore.ai")
_FALLBACK_MODELS = {"claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"}


class AnthropicProvider(AIProvider):
    name = "anthropic"

    def _client(self) -> anthropic.Anthropic:
        return anthropic.Anthropic(api_key=self.api_key, timeout=float(self.timeout), max_retries=1)

    def complete(self, system: str, messages: list[dict[str, str]], schema: dict) -> Completion:
        kwargs: dict = {}
        # A security question can trip the cyber classifier. Server-side fallback re-runs a declined
        # request on the model Anthropic recommends for that category instead of failing the analyst.
        if self.model in _FALLBACK_MODELS:
            kwargs = {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
        try:
            response = self._client().beta.messages.create(
                model=self.model,
                max_tokens=self.max_output_tokens,
                system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                messages=messages,
                output_config={"effort": "high", "format": {"type": "json_schema", "schema": schema}},
                **kwargs,
            )
        except anthropic.APITimeoutError as exc:
            raise AIError("timeout", "The AI provider did not respond in time. Please try again.", 504) from exc
        except anthropic.AuthenticationError as exc:
            raise AIError("auth", "The AI provider rejected the configured API key.", 502) from exc
        except anthropic.RateLimitError as exc:
            raise AIError("rate_limited", "The AI provider's rate limit was reached. Please wait and try again.", 429) from exc
        except anthropic.APIStatusError as exc:
            logger.warning("Anthropic API error: status=%s", exc.status_code)
            raise AIError("unavailable", f"The AI provider returned an error (HTTP {exc.status_code}).") from exc
        except anthropic.APIConnectionError as exc:
            raise AIError("unavailable", "The AI provider could not be reached.") from exc

        if response.stop_reason == "refusal":
            raise AIError("refusal", "The AI model declined this request. Try rephrasing the question around defensive investigation.", 422)
        if response.stop_reason == "max_tokens":
            raise AIError("invalid_output", "The AI response was too long and was cut off. Try a narrower question.")
        text = next((block.text for block in response.content if block.type == "text"), None)
        if not text:
            raise AIError("invalid_output", "The AI provider returned an empty response.")
        usage = response.usage
        return Completion(text=text, input_tokens=usage.input_tokens, output_tokens=usage.output_tokens, model=response.model)

    def test_connection(self) -> str:
        try:
            info = self._client().models.retrieve(self.model)
        except anthropic.AuthenticationError as exc:
            raise AIError("auth", "The API key was rejected.") from exc
        except anthropic.NotFoundError as exc:
            raise AIError("unavailable", f"The key works, but model {self.model} was not found.") from exc
        except anthropic.APIError as exc:
            raise AIError("unavailable", "Anthropic could not be reached.") from exc
        return f"Connected. Model available: {info.id}."


class _HttpProvider(AIProvider):
    """Shared request and error mapping for providers called directly over HTTP."""

    transport: httpx.BaseTransport | None = None

    def _request(self, method: str, url: str, **kwargs) -> dict:
        try:
            with httpx.Client(timeout=self.timeout, transport=self.transport) as client:
                response = client.request(method, url, **kwargs)
        except httpx.TimeoutException as exc:
            raise AIError("timeout", "The AI provider did not respond in time. Please try again.", 504) from exc
        except httpx.HTTPError as exc:
            raise AIError("unavailable", "The AI provider could not be reached.") from exc
        if response.status_code in {401, 403}:
            raise AIError("auth", "The AI provider rejected the configured API key.")
        if response.status_code == 429:
            raise AIError("rate_limited", "The AI provider's rate limit was reached. Please wait and try again.", 429)
        if response.status_code >= 400:
            logger.warning("%s API error: status=%s", self.name, response.status_code)
            raise AIError("unavailable", f"The AI provider returned an error (HTTP {response.status_code}).")
        try:
            return response.json()
        except ValueError as exc:
            raise AIError("invalid_output", "The AI provider returned an unreadable response.") from exc


class OpenAIProvider(_HttpProvider):
    name = "openai"
    base_url = "https://api.openai.com/v1"

    def complete(self, system: str, messages: list[dict[str, str]], schema: dict) -> Completion:
        data = self._request(
            "POST", f"{self.base_url}/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={
                "model": self.model,
                "max_completion_tokens": self.max_output_tokens,
                "messages": [{"role": "system", "content": system}, *messages],
                "response_format": {"type": "json_schema", "json_schema": {"name": "analysis", "strict": True, "schema": schema}},
            },
        )
        try:
            choice = data["choices"][0]
            if choice["message"].get("refusal"):
                raise AIError("refusal", "The AI model declined this request.", 422)
            if choice.get("finish_reason") == "length":
                raise AIError("invalid_output", "The AI response was too long and was cut off. Try a narrower question.")
            text = choice["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise AIError("invalid_output", "The AI provider returned an unexpected response.") from exc
        usage = data.get("usage") or {}
        return Completion(text=text, input_tokens=usage.get("prompt_tokens"), output_tokens=usage.get("completion_tokens"), model=data.get("model"))

    def test_connection(self) -> str:
        self._request("GET", f"{self.base_url}/models/{self.model}", headers={"Authorization": f"Bearer {self.api_key}"})
        return f"Connected. Model available: {self.model}."


class GeminiProvider(_HttpProvider):
    name = "gemini"
    base_url = "https://generativelanguage.googleapis.com/v1beta"

    @staticmethod
    def _gemini_schema(schema: dict) -> dict:
        """Gemini's response schema does not accept additionalProperties."""
        return {key: value for key, value in schema.items() if key != "additionalProperties"}

    def complete(self, system: str, messages: list[dict[str, str]], schema: dict) -> Completion:
        contents = [{"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]} for m in messages]
        data = self._request(
            "POST", f"{self.base_url}/models/{self.model}:generateContent",
            headers={"x-goog-api-key": self.api_key},
            json={
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": contents,
                "generationConfig": {"maxOutputTokens": self.max_output_tokens, "responseMimeType": "application/json",
                                     "responseSchema": self._gemini_schema(schema)},
            },
        )
        try:
            candidate = data["candidates"][0]
            if candidate.get("finishReason") == "SAFETY":
                raise AIError("refusal", "The AI model declined this request.", 422)
            if candidate.get("finishReason") == "MAX_TOKENS":
                raise AIError("invalid_output", "The AI response was too long and was cut off. Try a narrower question.")
            text = candidate["content"]["parts"][0]["text"]
        except (KeyError, IndexError, TypeError) as exc:
            raise AIError("invalid_output", "The AI provider returned an unexpected response.") from exc
        usage = data.get("usageMetadata") or {}
        return Completion(text=text, input_tokens=usage.get("promptTokenCount"), output_tokens=usage.get("candidatesTokenCount"), model=self.model)

    def test_connection(self) -> str:
        self._request("GET", f"{self.base_url}/models/{self.model}", headers={"x-goog-api-key": self.api_key})
        return f"Connected. Model available: {self.model}."


PROVIDERS: dict[str, type[AIProvider]] = {"anthropic": AnthropicProvider, "openai": OpenAIProvider, "gemini": GeminiProvider}
