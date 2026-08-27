export class DashboardAPIError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string) {
    super("Dashboard request failed");
    this.name = "DashboardAPIError";
    this.status = status;
    this.code = /^[a-z][a-z0-9_]{0,63}$/u.test(code) ? code : "unknown_error";
  }
}
