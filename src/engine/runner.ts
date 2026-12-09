import type { EngineDeps } from "./deps";
import { dueSecrets, rotateSecret, sweepOrphans, sweepRetiring } from "./rotate";
import { claimJob, purgeDeleted, runJob } from "./jobs";

/**
 * The scheduling loops shared by Keysquid's hosted worker and the
 * customer-hosted agent. Which secrets and jobs they see is decided by the
 * store's scope, not here.
 */
export type RunnerOptions = {
  tickMs: number;
  concurrency: number;
  log(msg: string): void;
  isStopping(): boolean;
  onTick?(): void;
  /** Extra periodic work (hosted worker: session cleanup, billing expiry). */
  housekeeping?(): Promise<void>;
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function startRunner(deps: EngineDeps, o: RunnerOptions): Promise<void> {
  // Fast loop for interactive jobs (validate / discover / rotate now / revoke).
  const jobsLoop = (async () => {
    while (!o.isStopping()) {
      try {
        const job = await claimJob(deps);
        if (job) {
          await runJob(deps, job);
          o.log(`job ${job.kind} done`);
          continue;
        }
      } catch (e) {
        o.log(`job loop error: ${(e as Error).message}`);
      }
      await sleep(1000);
    }
  })();

  const house = async () => {
    try {
      await purgeDeleted(deps);
      await o.housekeeping?.();
    } catch (e) {
      o.log(`housekeeping error: ${(e as Error).message}`);
    }
  };
  void house();
  const timer = setInterval(house, 15 * 60_000);
  timer.unref?.();

  const scheduler = (async () => {
    while (!o.isStopping()) {
      o.onTick?.();
      try {
        await sweepOrphans(deps);
        const due = await dueSecrets(deps, 100);
        for (let i = 0; i < due.length; i += o.concurrency) {
          const batch = due.slice(i, i + o.concurrency);
          const results = await Promise.allSettled(batch.map((id) => rotateSecret(deps, id, "schedule")));
          results.forEach((r, j) => o.log(`rotate ${batch[j]}: ${r.status === "fulfilled" ? r.value.status : `error ${(r.reason as Error).message}`}`));
        }
        const revoked = await sweepRetiring(deps);
        if (revoked) o.log(`revoked ${revoked} retired credential(s)`);
      } catch (e) {
        o.log(`scheduler error: ${(e as Error).message}`);
      }
      await sleep(o.tickMs);
    }
  })();

  return Promise.all([jobsLoop, scheduler]).then(() => clearInterval(timer));
}
