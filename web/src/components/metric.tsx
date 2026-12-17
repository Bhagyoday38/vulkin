interface MetricProps {
  label: string;
  value: string;
  detail: string;
  tone?: "orange" | "red" | "green";
}

export function Metric({ label, value, detail, tone }: MetricProps) {
  return (
    <article className={`metric-card ${tone ? `metric-${tone}` : ""}`}>
      <p className="metric-label">{label}</p>
      <p className="metric-value">{value}</p>
      <p className="metric-detail">{detail}</p>
    </article>
  );
}
