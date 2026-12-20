import { lstatSync, readFileSync, statfsSync } from 'node:fs';
import { arch, cpus, freemem, platform, totalmem } from 'node:os';

function virtualizationFlags() {
  if (platform() === 'linux') {
    try {
      const flags = new Set();
      const cpuInfo = readFileSync('/proc/cpuinfo', 'utf8');
      for (const [, value] of cpuInfo.matchAll(/^flags[\t ]*:[\t ]*(\S[^\r\n]*)/gm)) {
        for (const flag of value.trim().split(/\s+/)) flags.add(flag);
      }
      if (flags.size) {
        return {
          vmx: flags.has('vmx') ? 'PRESENT' : 'ABSENT',
          svm: flags.has('svm') ? 'PRESENT' : 'ABSENT',
        };
      }
    } catch {
      // A missing or inaccessible procfs leaves the flags unknown.
    }
  }
  return { vmx: 'UNKNOWN', svm: 'UNKNOWN' };
}

function kvmPresence() {
  if (platform() !== 'linux') return 'UNKNOWN';
  try {
    lstatSync('/dev/kvm');
    return 'PRESENT';
  } catch (error) {
    return error.code === 'ENOENT' ? 'ABSENT' : 'UNKNOWN';
  }
}

function freeDiskBytes(dataDir) {
  try {
    const { bavail, bsize } = statfsSync(dataDir, { bigint: true });
    const bytes = bavail * bsize;
    if (bytes >= 0n && bytes <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(bytes);
  } catch {
    // File-system capacity is unknown if the platform cannot supply it.
  }
  return null;
}

export function probeCapabilities(dataDir) {
  return {
    os: platform(),
    arch: arch(),
    cpu_count: cpus().length || null,
    total_ram_bytes: totalmem(),
    free_ram_bytes: freemem(),
    free_disk_bytes: freeDiskBytes(dataDir),
    virtualization: { ...virtualizationFlags(), dev_kvm: kvmPresence() },
  };
}
