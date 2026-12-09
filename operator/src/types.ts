export const GROUP = "secrets.keysquid.com";
export const VERSION = "v1alpha1";
export const PLURAL = "keysquidsecrets";
export const KIND = "KeysquidSecret";
export const API_VERSION = `${GROUP}/${VERSION}`;

export const ANN_OWNER = "secrets.keysquid.com/owner";
export const ANN_RESTARTED_AT = "secrets.keysquid.com/restartedAt";
export const LABEL_MANAGED_BY = "app.kubernetes.io/managed-by";
export const MANAGED_BY = "keysquid-operator";

export type WorkloadKind = "Deployment" | "StatefulSet" | "DaemonSet";

export type KeysquidSecretSpec = {
  agentUrl: string;
  project: string;
  env: string;
  path?: string;
  recursive?: boolean;
  resyncSeconds?: number;
  auth: {
    kubernetes?: { clientId: string; serviceAccountName?: string };
    universal?: { credentialsRef: { secretName: string; namespace?: string } };
  };
  managedSecret: { name: string; namespace?: string; type?: string; creationPolicy?: "Owner" | "Orphan" };
  template?: {
    includeAllSecrets?: boolean;
    data?: Record<string, string>;
    metadata?: { labels?: Record<string, string>; annotations?: Record<string, string> };
  };
  rolloutRestart?: { kind: WorkloadKind; name: string }[];
};

export type Condition = { type: string; status: "True" | "False" | "Unknown"; reason: string; message: string; lastTransitionTime: string; observedGeneration?: number };

export type KeysquidSecretStatus = {
  observedGeneration?: number;
  lastSyncTime?: string;
  lastChangeTime?: string;
  lastRolloutRestartTime?: string;
  syncedKeys?: number;
  conditions?: Condition[];
};

export type ObjectMeta = {
  name: string;
  namespace?: string;
  uid?: string;
  generation?: number;
  resourceVersion?: string;
  labels?: Record<string, string>;
  annotations?: Record<string, string>;
  ownerReferences?: { apiVersion: string; kind: string; name: string; uid: string; controller?: boolean; blockOwnerDeletion?: boolean }[];
  deletionTimestamp?: string;
};

export type KeysquidSecret = { apiVersion: string; kind: string; metadata: ObjectMeta; spec: KeysquidSecretSpec; status?: KeysquidSecretStatus };

export type KubeSecret = { apiVersion: "v1"; kind: "Secret"; metadata: ObjectMeta; type?: string; data?: Record<string, string> };

export type OperatorConfig = {
  /** Audience for minted service-account tokens. Never the API server's, so a leaked token can't call Kubernetes. */
  tokenAudience: string;
  /** Lifetime of minted tokens (seconds). */
  tokenExpirationSeconds: number;
  /** Allow credentialsRef / managedSecret in a namespace other than the CR's. Off by default (tenant isolation). */
  allowCrossNamespace: boolean;
  /** If non-empty, agentUrl must start with one of these prefixes. */
  allowedAgentUrls: string[];
  defaultResyncSeconds: number;
};

export const defaultConfig: OperatorConfig = {
  tokenAudience: "keysquid",
  tokenExpirationSeconds: 600,
  allowCrossNamespace: false,
  allowedAgentUrls: [],
  defaultResyncSeconds: 60,
};
