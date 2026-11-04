import { Compass } from "lucide-react";
import { Link } from "react-router-dom";
import { Card, EmptyState } from "../components/ui";

export default function NotFound() {
  return (
    <Card>
      <EmptyState icon={Compass} title="Page not found" action={<Link to="/" className="text-sm font-medium text-cyan hover:underline">Back to the overview</Link>}>
        This address does not match any page in SentinelCore AI.
      </EmptyState>
    </Card>
  );
}
