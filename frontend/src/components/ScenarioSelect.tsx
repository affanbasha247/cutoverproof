import type { ScenarioSummary } from "../types/api";

interface ScenarioSelectProps {
  scenarios: ScenarioSummary[];
  value: string;
  onChange: (scenarioId: string) => void;
  disabled?: boolean;
}

export default function ScenarioSelect({
  scenarios,
  value,
  onChange,
  disabled = false,
}: ScenarioSelectProps) {
  return (
    <label className="flex min-w-0 flex-col gap-1 text-xs text-muted">
      Scenario
      <select
        className="select min-w-[min(100%,22rem)]"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        disabled={disabled || scenarios.length === 0}
      >
        {scenarios.length === 0 ? (
          <option value="">No scenarios available</option>
        ) : (
          scenarios.map((scenario) => (
            <option key={scenario.id} value={scenario.id}>
              {scenario.title}
            </option>
          ))
        )}
      </select>
    </label>
  );
}
