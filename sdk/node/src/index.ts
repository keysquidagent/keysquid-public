export { KeysquidClient, DEFAULT_K8S_TOKEN_PATH, SDK_VERSION } from "./client.js";
export type { KeysquidAuth, KeysquidClientOptions, KeysquidLogger, Secret, Scope, ListOptions, ListResult, SetResult } from "./client.js";
export { KeysquidError, KeysquidAuthError } from "./errors.js";
export { signV4, signedGetCallerIdentity, type AwsCredentials } from "./sigv4.js";
export { resolveAwsCredentials } from "./aws-credentials.js";
