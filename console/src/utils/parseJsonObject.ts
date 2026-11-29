export function parseJsonObject(
  value: string,
  label: string,
): Record<string, unknown> {
  if (!value.trim()) {
    return {};
  }
  const parsed: unknown = JSON.parse(value);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}
