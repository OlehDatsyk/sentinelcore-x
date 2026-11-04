import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, errorMessage } from "../lib/api";
import { INCIDENT_STATUSES, INCIDENT_STATUS_LABEL, SEVERITIES, SEVERITY_LABEL } from "../lib/format";
import type { IncidentDetail, Severity, User } from "../lib/types";
import { Button, Field, Input, Modal, Notice, Select, Textarea, useToast } from "./ui";

interface Initial { id?: string; title?: string; description?: string; severity?: Severity; status?: string; assignee_id?: string | null }

export function IncidentForm({ initial, eventIds, onClose, onSaved }: { initial?: Initial; eventIds?: string[]; onClose: () => void; onSaved?: (incident: IncidentDetail) => void }) {
  const toast = useToast();
  const client = useQueryClient();
  const editing = !!initial?.id;
  const [form, setForm] = useState({ title: initial?.title ?? "", description: initial?.description ?? "", severity: initial?.severity ?? ("medium" as Severity), status: initial?.status ?? "new", assignee_id: initial?.assignee_id ?? "" });
  const members = useQuery({ queryKey: ["members"], queryFn: () => api<User[]>("/workspace/members") });
  const save = useMutation({
    mutationFn: () => {
      const body = { ...form, assignee_id: form.assignee_id || null };
      return editing ? api<IncidentDetail>(`/incidents/${initial!.id}`, { method: "PATCH", body }) : api<IncidentDetail>("/incidents", { method: "POST", body: { ...body, event_ids: eventIds ?? [] } });
    },
    onSuccess: (incident) => {
      toast.show(editing ? "Incident updated." : `Incident ${incident.ref} created.`);
      void client.invalidateQueries();
      onSaved?.(incident);
      onClose();
    },
  });
  return (
    <Modal title={editing ? "Edit incident" : "Create incident"} description={eventIds?.length ? `${eventIds.length} event will be linked.` : undefined} onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button type="submit" form="incident-form" variant="primary" loading={save.isPending}>{editing ? "Save changes" : "Create incident"}</Button></>}>
      <form id="incident-form" className="space-y-3" onSubmit={(event) => { event.preventDefault(); save.mutate(); }}>
        {save.error && <Notice tone="crit">{errorMessage(save.error)}</Notice>}
        <Field label="Title">{(id) => <Input id={id} required minLength={3} maxLength={200} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />}</Field>
        <Field label="Description">{(id) => <Textarea id={id} rows={4} maxLength={10000} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />}</Field>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Severity">{(id) => <Select id={id} value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value as Severity })}>{SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}</Select>}</Field>
          <Field label="Status">{(id) => <Select id={id} value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>{INCIDENT_STATUSES.map((s) => <option key={s} value={s}>{INCIDENT_STATUS_LABEL[s]}</option>)}</Select>}</Field>
          <Field label="Assigned analyst">{(id) => <Select id={id} value={form.assignee_id ?? ""} onChange={(e) => setForm({ ...form, assignee_id: e.target.value })}><option value="">Unassigned</option>{members.data?.filter((m) => m.is_active).map((m) => <option key={m.id} value={m.id}>{m.full_name}</option>)}</Select>}</Field>
        </div>
      </form>
    </Modal>
  );
}
