export const numberFormat = new Intl.NumberFormat("en-US");
const timeFormat = new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

export function formatTime(value: string | undefined): string {
  return value === undefined ? "No evidence received" : `${timeFormat.format(new Date(value))} UTC`;
}
