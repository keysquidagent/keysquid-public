import type { DestinationDefinition } from "../types";
import { awsParameterStore, azureAppConfiguration, azureKeyVault, cloudflarePages, cloudflareSecretsStore, databricks, ociVault, ovh } from "./wave2/cloud";
import { azureDevOps, bitbucket, circleci, gitlabCi, octopusDeploy, rundeck, spaceliftDest, teamcity, terraformCloud, travisCi } from "./wave2/ci";
import { camunda, checkly, cloud66, hasuraCloud, humanitec, laravelForge, northflank, portainer, qovery, triggerDev, windmill, zabbixDest } from "./wave2/platforms";
import { chefDataBags, keeperDest, onePassword } from "./wave2/vaults";

/** Additional sync destinations (parity wave 2). Each also works as a secret-sync target. */
export const wave2Destinations: DestinationDefinition[] = [
  // Cloud secret stores
  awsParameterStore,
  azureKeyVault,
  azureAppConfiguration,
  ociVault,
  cloudflarePages,
  cloudflareSecretsStore,
  databricks,
  ovh,
  // CI/CD
  gitlabCi,
  azureDevOps,
  bitbucket,
  circleci,
  travisCi,
  teamcity,
  terraformCloud,
  spaceliftDest,
  octopusDeploy,
  rundeck,
  // Platforms
  hasuraCloud,
  humanitec,
  northflank,
  qovery,
  laravelForge,
  windmill,
  checkly,
  zabbixDest,
  camunda,
  portainer,
  cloud66,
  triggerDev,
  // Password managers / config management
  onePassword,
  keeperDest,
  chefDataBags,
];
