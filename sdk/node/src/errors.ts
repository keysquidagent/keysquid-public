/** Error raised by the Keysquid SDK. `status` is the agent's HTTP status (0 for network/timeout errors). */
export class KeysquidError extends Error {
  readonly status: number;
  readonly retryable: boolean;
  constructor(message: string, status = 0, retryable = false) {
    super(message);
    this.name = "KeysquidError";
    this.status = status;
    this.retryable = retryable;
  }
}

/** Login failed or the agent rejected the access token (401/403 from an auth endpoint). */
export class KeysquidAuthError extends KeysquidError {
  constructor(message: string, status: number) {
    super(message, status, false);
    this.name = "KeysquidAuthError";
  }
}
