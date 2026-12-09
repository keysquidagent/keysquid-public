import { describe, expect, it } from "vitest";
import { persistentDir } from "../agent/persist";

const line = (mp: string) => `36 35 98:0 / ${mp} rw,noatime master:1 - ext4 /dev/sda1 rw`;

describe("agent volume check (spend the setup code only with a real volume)", () => {
  it("accepts a volume mounted at /data or above it", () => {
    expect(persistentDir("/data", [line("/"), line("/data")].join("\n"))).toBe(true);
    expect(persistentDir("/data/agent", [line("/"), line("/data")].join("\n"))).toBe(true);
    expect(persistentDir("/var/lib/keysquid", [line("/"), line("/var/lib")].join("\n"))).toBe(true);
  });
  it("refuses the container's own root filesystem", () => {
    expect(persistentDir("/data", [line("/"), line("/proc"), line("/etc/hosts"), line("/dev/shm")].join("\n"))).toBe(false);
    expect(persistentDir("/database", [line("/"), line("/data")].join("\n"))).toBe(false);
  });
  it("can't tell without mount information", () => {
    expect(persistentDir("/data", "")).toBe(null);
  });
});
