/**
 * VIGILANTE Ring-0 Kernel & Syscall Rootkit Hunter Engine
 * Detects kernel hook tampering, syscall table hijacking, hidden LKM modules,
 * kernel taint flags, and user-space/kernel-space rootkit artifacts.
 *
 * Honesty rules (sweep4 B-9/B-29/B-30/B-57): a check that did not run on
 * real data reports UNKNOWN, never CLEAN/PRISTINE; coverage is tracked
 * per check; heuristics that fire on healthy kernels (sysfs built-ins,
 * sys_call_table in .rodata, ftrace symbol presence) do not produce
 * CRITICAL verdicts.
 */

import fsSync from 'node:fs';
import path from 'node:path';

/**
 * Standard Linux Kernel Taint Flags
 */
export const TAINT_FLAGS = [
  { bit: 0, flag: 'PROPRIETARY_MODULE', char: 'P', desc: 'Proprietary module loaded', severity: 'MEDIUM' },
  { bit: 1, flag: 'FORCED_MODULE', char: 'F', desc: 'Module was forcefully loaded (insmod -f)', severity: 'HIGH' },
  { bit: 2, flag: 'UNSAFE_SMP', char: 'S', desc: 'SMP with non-SMP kernel / SMP unsafe', severity: 'LOW' },
  { bit: 3, flag: 'FORCED_UNLOAD', char: 'R', desc: 'Module was forcefully unloaded (rmmod -f)', severity: 'HIGH' },
  { bit: 4, flag: 'MACHINE_CHECK', char: 'M', desc: 'Hardware Machine Check Exception occurred', severity: 'MEDIUM' },
  { bit: 5, flag: 'BAD_PAGE', char: 'B', desc: 'Corrupted memory page referenced', severity: 'HIGH' },
  { bit: 6, flag: 'USER_REQUEST', char: 'U', desc: 'Taint requested by userspace application', severity: 'LOW' },
  { bit: 7, flag: 'KERNEL_DIED', char: 'D', desc: 'Kernel has died or oopsed previously', severity: 'HIGH' },
  { bit: 8, flag: 'OVERRIDDEN_ACPI', char: 'A', desc: 'ACPI table overridden by user', severity: 'LOW' },
  { bit: 9, flag: 'KERNEL_WARN', char: 'W', desc: 'Kernel warning issued', severity: 'LOW' },
  { bit: 10, flag: 'STAGING_DRIVER', char: 'C', desc: 'Staging driver loaded', severity: 'LOW' },
  { bit: 11, flag: 'FIRMWARE_WORKAROUND', char: 'I', desc: 'Firmware bug workaround applied', severity: 'LOW' },
  { bit: 12, flag: 'OUT_OF_TREE_MODULE', char: 'O', desc: 'Out-of-tree external module loaded', severity: 'MEDIUM' },
  { bit: 13, flag: 'UNSIGNED_MODULE', char: 'E', desc: 'Unsigned kernel module loaded', severity: 'HIGH' },
  { bit: 14, flag: 'SOFTLOCKUP', char: 'L', desc: 'Soft lockup occurred', severity: 'MEDIUM' },
  { bit: 15, flag: 'LIVEPATCH', char: 'K', desc: 'Kernel livepatching applied', severity: 'LOW' }
];

/**
 * Known Linux Rootkit Fingerprints & Prefixes
 */
export const ROOTKIT_SIGNATURES = [
  { name: 'Diamorphine', prefix: 'diamorphine', signal: 64, technique: 'T1014', desc: 'Diamorphine LKM rootkit hook' },
  { name: 'Reptile', prefix: 'reptile', signal: 64, technique: 'T1014', desc: 'Reptile LKM stealth rootkit' },
  { name: 'Adore-ng', prefix: 'adore', signal: 0, technique: 'T1014', desc: 'Adore-ng process/file stealth rootkit' },
  { name: 'KBeast', prefix: 'kbeast', signal: 0, technique: 'T1014', desc: 'Kernel Beast LKM rootkit' },
  { name: 'Vlany', prefix: 'vlany', signal: 0, technique: 'T1574.006', desc: 'Vlany LD_PRELOAD userspace rootkit' },
  { name: 'Suterusu', prefix: 'suterusu', signal: 0, technique: 'T1014', desc: 'Suterusu kernel inline hooking framework' }
];

// /sys/module entries that are built into the kernel image on stock
// distros and therefore legitimately absent from /proc/modules (B-29).
// This list is a floor, not proof: callers with access to
// /lib/modules/<ver>/modules.builtin should pass it via
// options.builtinModules / options.modulesBuiltinContent, and
// sysfs-only entries that remain unexplained are reported as
// MEDIUM suspects, not CRITICAL certainties.
const KNOWN_BUILTIN_SYSFS_MODULES = new Set([
  'kernel', 'workqueue', 'debugfs', 'tracepoint', 'tracing', 'ftrace',
  'kprobes', 'uprobes', 'bpf', 'cgroup', 'cpufreq', 'cpuidle', 'thermal',
  'acpi', 'efi', 'pci', 'usbcore', 'scsi_mod', 'block', 'net', 'ipv6',
  'ipv4', 'tcp_cubic', 'ext4', 'vfat', 'overlay', 'fuse', 'loop',
  'dm_mod', 'md_mod', 'raid0', 'raid1', 'raid10', 'raid456', 'async_tx',
  'crypto', 'libata', 'ahci', 'nvme_core', 'nvme', 'sr_mod', 'cdrom',
  'input', 'evdev', 'hid', 'hid_generic', 'i8042', 'atkbd', 'psmouse',
  'serio', 'tty', 'pty', 'random', 'printk', 'module', 'firmware_class',
  'dmi', 'wmi', 'button', 'battery', 'ac', 'video', 'backlight',
  'snd', 'snd_hda_intel', 'soundcore', 'drm', 'i915', 'amdgpu', 'nouveau',
  'e1000e', 'igb', 'ixgbe', 'r8169', 'virtio', 'virtio_pci', 'virtio_net',
  'virtio_blk', 'vhost', 'kvm', 'kvm_intel', 'kvm_amd', 'xen_core',
  'apparmor', 'selinux', 'audit', 'integrity', 'ima', 'evm', 'keys',
  'xfs', 'btrfs', 'jbd2', 'mbcache', 'crc32c_intel', 'aesni_intel',
  'xt_conntrack', 'nf_conntrack', 'nf_nat', 'ip_tables', 'iptable_filter',
  'bridge', 'stp', 'llc', 'bonding', 'vlan', '8021q', 'tun', 'tap',
  'bluetooth', 'cfg80211', 'mac80211', 'rfkill', 'iwlwifi', 'ath9k',
  'usb_storage', 'uas', 'xhci_hcd', 'ehci_hcd', 'ohci_hcd', 'uhci_hcd',
  'sd_mod', 'sg', 'st', 'ch', 'ses', 'enclosure', 'target_core_mod',
  'iscsi_tcp', 'libiscsi', 'scsi_transport_iscsi', 'nfs', 'nfsv4',
  'lockd', 'sunrpc', 'cifs', 'smbfs', 'autofs4', 'binfmt_misc',
  'squashfs', 'isofs', 'udf', 'nls_utf8', 'nls_cp437', 'fat', 'msdos',
  'exfat', 'ntfs3', 'hfsplus', 'jfs', 'reiserfs', 'nilfs2', 'f2fs',
  'erofs', 'zonefs', 'pstore', 'ramoops', 'efi_pstore', 'mtd', 'ubi',
  'watchdog', 'iTCO_wdt', 'sp5100_tco', 'softdog', 'led_class',
  'gpio_generic', 'pinctrl', 'clk', 'regulator', 'power_supply',
  'hwmon', 'coretemp', 'k10temp', 'acpi_cpufreq', 'intel_pstate',
  'amd_pstate', 'schedutil', 'ondemand', 'conservative', 'powersave',
  'performance', 'userspace', 'cpufreq_ondemand', 'processor', 'fan',
  'thermal_sys', 'intel_thermal', 'x86_pkg_temp_thermal'
]);

function sanitizeEcho(value, maxLen = 120) {
  const cleaned = String(value ?? '').replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…[truncated]` : cleaned;
}

/** Basenames only for preload values: paths can carry sensitive dirs. */
function preloadBasenames(value) {
  return String(value ?? '')
    .split(/[:\s]+/)
    .filter(Boolean)
    .map(p => sanitizeEcho(path.basename(p), 80))
    .join(', ');
}

/**
 * Parse /proc/kallsyms content into structured symbols
 * @param {string} content Content of /proc/kallsyms
 * @returns {Array<Object>}
 */
export function parseKallsyms(content = '') {
  if (typeof content !== 'string' || !content) return [];
  const symbols = [];

  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const parts = trimmed.split(/\s+/);
    if (parts.length < 3) continue;

    const [addrStr, type, name, moduleWithBrackets] = parts;
    if (!/^[0-9a-fA-F]+$/.test(addrStr) || typeof name !== 'string' || !name) continue;
    const isHashed = /^0+$/.test(addrStr);
    const module = moduleWithBrackets ? moduleWithBrackets.replace(/^\[|\]$/g, '') : null;

    let numAddress = 0n;
    if (!isHashed) {
      try {
        numAddress = BigInt('0x' + addrStr);
      } catch {
        numAddress = 0n;
      }
    }

    symbols.push({ address: addrStr, numAddress, type, name, module, isHashed });
  }

  return symbols;
}

/** Coerce one symbol entry; returns null for malformed shapes (B-57). */
function coerceSymbol(sym) {
  if (!sym || typeof sym !== 'object') return null;
  if (typeof sym.name !== 'string' || !sym.name) return null;
  let numAddress = 0n;
  if (typeof sym.numAddress === 'bigint') numAddress = sym.numAddress;
  else if (typeof sym.numAddress === 'number' && Number.isFinite(sym.numAddress)) numAddress = BigInt(Math.trunc(sym.numAddress));
  else if (typeof sym.address === 'string' && /^[0-9a-fA-F]+$/.test(sym.address.trim())) {
    try { numAddress = BigInt('0x' + sym.address.trim()); } catch { numAddress = 0n; }
  }
  return {
    name: sym.name,
    address: typeof sym.address === 'string' ? sym.address : numAddress.toString(16),
    numAddress,
    type: typeof sym.type === 'string' ? sym.type : null,
    module: typeof sym.module === 'string' && sym.module ? sym.module : null,
    isHashed: sym.isHashed === true || numAddress === 0n
  };
}

function coerceSymbolList(kallsymsSymbols) {
  const raw = Array.isArray(kallsymsSymbols)
    ? kallsymsSymbols
    : (typeof kallsymsSymbols === 'string' ? parseKallsyms(kallsymsSymbols) : []);
  return raw.map(coerceSymbol).filter(Boolean);
}

/**
 * Coverage of a kallsyms-based check: scanned only when real symbols
 * with non-zero addresses were present. Hashed/zeroed kallsyms
 * (kptr_restrict) or empty input is UNKNOWN, not clean (B-9).
 */
export function assessKallsymsCoverage(kallsymsSymbols) {
  const symbolList = coerceSymbolList(kallsymsSymbols);
  const usable = symbolList.filter(s => s.numAddress > 0n);
  if (symbolList.length === 0) {
    return { status: 'not-scanned', assessed: false, symbolCount: 0, usableSymbolCount: 0, reason: 'no kallsyms data supplied' };
  }
  if (usable.length === 0) {
    return { status: 'unreadable', assessed: false, symbolCount: symbolList.length, usableSymbolCount: 0, reason: 'all kallsyms addresses are zeroed (kptr_restrict); bounds checks cannot run' };
  }
  return { status: 'scanned', assessed: true, symbolCount: symbolList.length, usableSymbolCount: usable.length, reason: null };
}

/**
 * Detect syscall hooking and address redirection
 * @param {Array<Object>|string} kallsymsSymbols parsed symbols or raw kallsyms text
 * @param {Object} [baselineMap={}] Expected address / symbol mapping
 * @param {Object} [options={}]
 * @returns {Array<Object>} anomalies; `.coverage` describes whether the check actually ran
 */
export function detectSyscallHooking(kallsymsSymbols = [], baselineMap = {}, options = {}) {
  const anomalies = [];
  const symbolList = coerceSymbolList(kallsymsSymbols);
  const baseline = baselineMap && typeof baselineMap === 'object' ? baselineMap : {};

  const textSym = symbolList.find(s => s.name === '_text');
  const etextSym = symbolList.find(s => s.name === '_etext');
  const textStart = textSym?.numAddress || 0n;
  const textEnd = etextSym?.numAddress || 0n;
  const hasBounds = textStart > 0n && textEnd > textStart;

  const criticalSyscalls = [
    'sys_call_table',
    'sys_read',
    'sys_write',
    'sys_open',
    'sys_openat',
    'sys_execve',
    'sys_execveat',
    'sys_getdents',
    'sys_getdents64',
    'sys_kill',
    'sys_ptrace',
    'sys_clone',
    'sys_bpf'
  ];
  // Data symbols live in .rodata/.data, outside _text.._etext on stock
  // kernels; bounds-checking them is a false positive (B-29).
  const dataSymbols = new Set(['sys_call_table']);

  for (const name of criticalSyscalls) {
    const matching = symbolList.filter(s => s.name === name || s.name === `__x64_${name}`);
    for (const sym of matching) {
      if (sym.module && !dataSymbols.has(name)) {
        anomalies.push({
          syscall: sym.name,
          address: sym.address,
          hookType: 'LKM_MODULE_HIJACK',
          module: sym.module,
          severity: 'CRITICAL',
          mitreTechnique: 'T1014',
          details: `Syscall '${sym.name}' redirected to external loadable module [${sym.module}] instead of core kernel text.`
        });
      }

      if (hasBounds && sym.numAddress > 0n && !dataSymbols.has(name)) {
        if (sym.numAddress < textStart || sym.numAddress > textEnd) {
          anomalies.push({
            syscall: sym.name,
            address: sym.address,
            hookType: 'OUT_OF_BOUNDS_TEXT_HOOK',
            module: sym.module,
            severity: 'CRITICAL',
            mitreTechnique: 'T1014',
            details: `Syscall '${sym.name}' address (0x${sym.address}) is outside kernel text boundaries (0x${textStart.toString(16)} - 0x${textEnd.toString(16)}).`
          });
        }
      }

      const expected = baseline[sym.name];
      if (expected && typeof expected === 'object' && typeof expected.address === 'string'
        && sym.numAddress > 0n
        && expected.address.toLowerCase().replace(/^0x/, '') !== sym.address.toLowerCase().replace(/^0x/, '')) {
        anomalies.push({
          syscall: sym.name,
          address: sym.address,
          expectedAddress: expected.address,
          hookType: 'BASELINE_ADDRESS_MISMATCH',
          severity: 'HIGH',
          mitreTechnique: 'T1014',
          details: `Syscall '${sym.name}' address 0x${sym.address} does not match baseline expected address 0x${expected.address}.`
        });
      }
    }
  }

  // B-29: mere presence of ftrace/kprobe handler symbols is normal on
  // stock kernels; without a baseline of *attached* hooks it proves
  // nothing, so that heuristic is dropped rather than reported.

  anomalies.coverage = assessKallsymsCoverage(symbolList);
  if (anomalies.coverage.assessed && !hasBounds) {
    anomalies.coverage = {
      ...anomalies.coverage,
      status: 'partial',
      assessed: false,
      reason: 'kallsyms present but _text/_etext bounds missing or zeroed; bounds checks could not run'
    };
  }
  return anomalies;
}

/**
 * Detect hidden loadable kernel modules (LKMs) by comparing /proc/modules and /sys/module.
 * Sysfs-only entries are suspects, not proof (B-29): built-in modules
 * legitimately appear only in sysfs. Pass options.builtinModules (array)
 * or options.modulesBuiltinContent (modules.builtin text) to exclude the
 * host's real built-ins; options.sysModuleDetails may map name ->
 * { hasRefcnt } (loadable modules have a refcnt file, built-ins usually
 * do not).
 * @param {string} procModulesContent Content of /proc/modules
 * @param {Array<string>|string} sysModuleList List or paths of /sys/module/*
 * @param {Object} [options={}]
 * @returns {{ hiddenModules: Array<Object>, totalProcModules: number, totalSysfsModules: number, coverage: Object }}
 */
export function detectHiddenModules(procModulesContent = '', sysModuleList = [], options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const procModuleSet = new Set();
  const procText = typeof procModulesContent === 'string' ? procModulesContent : '';
  for (const line of procText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [modName] = trimmed.split(/\s+/);
    if (modName) procModuleSet.add(modName.replace(/-/g, '_'));
  }

  const sysModuleSet = new Set();
  const sysItems = Array.isArray(sysModuleList)
    ? sysModuleList
    : (typeof sysModuleList === 'string' ? sysModuleList.split(/\s+/) : []);
  for (const item of sysItems) {
    if (typeof item !== 'string') continue;
    const name = path.basename(item.replace(/\/+$/, '')).replace(/-/g, '_');
    if (name && name !== '.' && name !== '/') sysModuleSet.add(name);
  }

  const builtinSet = new Set(KNOWN_BUILTIN_SYSFS_MODULES);
  const addBuiltin = (raw) => {
    if (typeof raw !== 'string') return;
    // modules.builtin lines look like kernel/drivers/net/e1000e.ko
    const base = path.basename(raw.trim()).replace(/\.ko(\.(gz|xz|zst))?$/, '');
    if (base) builtinSet.add(base.replace(/-/g, '_'));
  };
  if (Array.isArray(opts.builtinModules)) opts.builtinModules.forEach(addBuiltin);
  if (typeof opts.modulesBuiltinContent === 'string') {
    opts.modulesBuiltinContent.split(/\r?\n/).forEach(addBuiltin);
  }
  const details = opts.sysModuleDetails && typeof opts.sysModuleDetails === 'object'
    ? opts.sysModuleDetails : {};

  const hiddenModules = [];
  for (const mod of sysModuleSet) {
    if (procModuleSet.has(mod) || builtinSet.has(mod)) continue;
    const detail = details[mod] || details[mod.replace(/_/g, '-')];
    if (detail && detail.hasRefcnt === false) continue; // built-in shape
    hiddenModules.push({
      name: mod,
      reason: 'PRESENT_IN_SYSFS_BUT_HIDDEN_FROM_PROC_MODULES',
      severity: 'MEDIUM',
      mitreTechnique: 'T1014',
      details: `Module '${mod}' has a sysfs entry in /sys/module but is missing from /proc/modules. This is consistent with linked-list unlinking, but also with a built-in module not in the known-builtin set; verify against /lib/modules/<version>/modules.builtin before treating as a hidden LKM.`
    });
  }

  const assessed = procModuleSet.size > 0 && sysModuleSet.size > 0;
  return {
    hiddenModules,
    totalProcModules: procModuleSet.size,
    totalSysfsModules: sysModuleSet.size,
    coverage: {
      status: assessed ? 'scanned' : 'not-scanned',
      assessed,
      reason: assessed ? null : 'both /proc/modules content and a /sys/module listing are required; one or both were empty'
    }
  };
}

/**
 * Analyze Linux kernel taint bitmask.
 * Invalid or absent input is UNKNOWN (B-30), never PRISTINE; an explicit
 * 0 is the only input that reports untainted. Unknown bits (>= 16) are
 * decoded as unknown flags, not silently dropped.
 * @param {number|string} [taintVal] Bitmask value (e.g. 0, 4096, "4096")
 * @returns {Object} Decoded taint assessment
 */
export function analyzeKernelTaint(taintVal) {
  let val = null;
  if (typeof taintVal === 'number' && Number.isInteger(taintVal) && taintVal >= 0) {
    val = taintVal;
  } else if (typeof taintVal === 'string' && /^\d+$/.test(taintVal.trim())) {
    val = Number(taintVal.trim());
    if (!Number.isSafeInteger(val)) val = null;
  }

  if (val === null) {
    return {
      taintValue: null,
      isTainted: null,
      activeFlagsCount: 0,
      flags: [],
      riskAssessment: 'UNKNOWN',
      error: 'Kernel taint value was absent or not a non-negative integer; taint state was not assessed'
    };
  }

  const bigVal = BigInt(val);
  const activeFlags = [];
  for (const item of TAINT_FLAGS) {
    if ((bigVal & (1n << BigInt(item.bit))) !== 0n) {
      activeFlags.push({
        bit: item.bit,
        flag: item.flag,
        char: item.char,
        description: item.desc,
        severity: item.severity
      });
    }
  }
  let unknownBits = 0;
  for (let bit = 16; bit < 63; bit += 1) {
    if ((bigVal & (1n << BigInt(bit))) !== 0n) {
      unknownBits += 1;
      activeFlags.push({
        bit,
        flag: `UNKNOWN_TAINT_BIT_${bit}`,
        char: '?',
        description: 'Taint bit not in the known flag table (newer kernel or corruption); severity unassessed',
        severity: 'MEDIUM'
      });
    }
  }

  const hasHigh = activeFlags.some(f => f.severity === 'HIGH');
  const knownMedium = activeFlags.some(f => f.severity === 'MEDIUM' && !f.flag.startsWith('UNKNOWN_TAINT_BIT_'));
  const riskAssessment = val === 0
    ? 'PRISTINE_UNTAINTED'
    : hasHigh ? 'HIGH_RISK_TAINTED'
      : unknownBits > 0 && !knownMedium ? 'UNKNOWN_TAINT_BITS'
        : knownMedium || unknownBits > 0 ? 'ELEVATED_TAINTED' : 'LOW_RISK_TAINTED';

  return {
    taintValue: val,
    isTainted: val !== 0,
    activeFlagsCount: activeFlags.length,
    flags: activeFlags,
    riskAssessment
  };
}

/**
 * Scan filesystem and environment for known Linux rootkit artifacts.
 * An unreadable ld.so.preload is itself a finding (B-30); echoed values
 * are reduced to basenames and truncated (B-57); signature matching is
 * anchored so `adorable.js` does not match Adore (B-57).
 * @param {Object} [options={}] { ldPreloadPath, env, fileList }
 * @returns {Array<Object>} findings; `.coverage` notes what was checked
 */
export function scanRootkitArtifacts(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const findings = [];
  const preloadPath = typeof opts.ldPreloadPath === 'string' && opts.ldPreloadPath
    ? opts.ldPreloadPath : '/etc/ld.so.preload';
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const fileList = Array.isArray(opts.fileList) ? opts.fileList.filter(f => typeof f === 'string') : [];

  if (env.LD_PRELOAD) {
    findings.push({
      type: 'LD_PRELOAD_ENV_INJECTION',
      severity: 'CRITICAL',
      mitreTechnique: 'T1574.006',
      target: 'LD_PRELOAD',
      details: `Environment variable LD_PRELOAD is active (libraries: ${preloadBasenames(env.LD_PRELOAD) || 'unparseable value'})`
    });
  }

  let preloadStatus = 'absent';
  try {
    const content = fsSync.readFileSync(preloadPath, 'utf8').trim();
    preloadStatus = content.length > 0 ? 'present' : 'empty';
    if (content.length > 0) {
      findings.push({
        type: 'LD_PRELOAD_FILE_MODIFIED',
        severity: 'HIGH',
        mitreTechnique: 'T1574.006',
        target: preloadPath,
        details: `${preloadPath} contains preloaded shared libraries (libraries: ${preloadBasenames(content) || 'unparseable content'})`
      });
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      preloadStatus = 'absent';
    } else {
      preloadStatus = 'unreadable';
      findings.push({
        type: 'LD_PRELOAD_FILE_UNREADABLE',
        severity: 'HIGH',
        mitreTechnique: 'T1574.006',
        target: preloadPath,
        details: `${preloadPath} exists but could not be read (${sanitizeEcho(err?.code || err?.message || 'unknown error', 60)}); preload state was not assessed`
      });
    }
  }

  for (const filePath of fileList) {
    const base = path.basename(filePath).toLowerCase();
    const stem = base.replace(/\.(ko|so|o|a|dll|dylib)(\..*)?$/, '');
    for (const sig of ROOTKIT_SIGNATURES) {
      // Anchored: exact stem, or prefix followed by a separator.
      const anchored = stem === sig.prefix
        || stem.startsWith(`${sig.prefix}_`)
        || stem.startsWith(`${sig.prefix}-`)
        || stem.startsWith(`${sig.prefix}.`);
      if (anchored) {
        findings.push({
          type: 'ROOTKIT_FILE_SIGNATURE_MATCH',
          severity: 'CRITICAL',
          mitreTechnique: sig.technique,
          target: filePath,
          rootkitName: sig.name,
          details: `File name matches signature for rootkit '${sig.name}': ${sanitizeEcho(filePath)}`
        });
      }
    }
  }

  findings.coverage = {
    status: preloadStatus === 'unreadable' ? 'partial' : 'scanned',
    assessed: preloadStatus !== 'unreadable',
    ldPreloadFile: preloadStatus,
    envChecked: true,
    filesChecked: fileList.length,
    reason: preloadStatus === 'unreadable' ? 'ld.so.preload could not be read' : null
  };
  return findings;
}

function normalizeCoverageEntry(entry) {
  if (entry === true || entry === 'scanned') return { status: 'scanned', assessed: true, reason: null };
  if (entry && typeof entry === 'object') {
    const assessed = entry.assessed === true || entry.status === 'scanned';
    return {
      status: typeof entry.status === 'string' ? entry.status : (assessed ? 'scanned' : 'not-scanned'),
      assessed,
      reason: entry.reason || null
    };
  }
  return { status: 'not-scanned', assessed: false, reason: 'check was not run or its coverage was not reported' };
}

/**
 * Compile a comprehensive rootkit audit report.
 * Overall status is UNKNOWN unless every check actually ran on real
 * data (B-9): pass `coverage: { syscall, hiddenModules, taint,
 * artifacts }` (entries true/'scanned' or the `.coverage` objects the
 * detectors return). Taint severity folds into the overall status
 * (B-30). Findings still dominate: a CRITICAL finding is COMPROMISED
 * even under partial coverage.
 * @param {Object} auditComponents
 * @returns {Object} Structured report
 */
export function generateRootkitReport({
  syscallAnomalies = [],
  hiddenModules = [],
  taintAssessment = null,
  artifacts = [],
  coverage = null
} = {}) {
  const syscallList = Array.isArray(syscallAnomalies) ? syscallAnomalies : [];
  const hiddenList = Array.isArray(hiddenModules) ? hiddenModules : [];
  const artifactList = Array.isArray(artifacts) ? artifacts : [];
  const allFindings = [...syscallList, ...hiddenList, ...artifactList];

  const cov = coverage && typeof coverage === 'object' ? coverage : {};
  const taintAssessed = Boolean(taintAssessment)
    && taintAssessment.taintValue !== null
    && taintAssessment.taintValue !== undefined
    && taintAssessment.riskAssessment !== 'UNKNOWN';
  const coverageReport = {
    syscall: normalizeCoverageEntry(cov.syscall ?? syscallList.coverage),
    hiddenModules: normalizeCoverageEntry(cov.hiddenModules),
    taint: cov.taint !== undefined
      ? normalizeCoverageEntry(cov.taint)
      : (taintAssessed
        ? { status: 'scanned', assessed: true, reason: null }
        : { status: 'not-scanned', assessed: false, reason: 'kernel taint was not assessed' }),
    artifacts: normalizeCoverageEntry(cov.artifacts ?? artifactList.coverage)
  };
  const fullyAssessed = Object.values(coverageReport).every(c => c.assessed);

  const criticalCount = allFindings.filter(f => f && f.severity === 'CRITICAL').length;
  const highCount = allFindings.filter(f => f && f.severity === 'HIGH').length;
  const taintFlags = taintAssessment && Array.isArray(taintAssessment.flags) ? taintAssessment.flags : [];
  const taintHasHigh = taintFlags.some(f => f.severity === 'HIGH');
  const taintHasMedium = taintFlags.some(f => f.severity === 'MEDIUM');

  let overallStatus;
  if (criticalCount > 0) overallStatus = 'COMPROMISED_CRITICAL';
  else if (highCount > 0 || taintHasHigh) overallStatus = 'SUSPICIOUS_HIGH';
  else if (allFindings.length > 0 || taintHasMedium || taintAssessment?.isTainted) overallStatus = 'WARNING';
  else if (!fullyAssessed) overallStatus = 'UNKNOWN';
  else overallStatus = 'CLEAN';

  return {
    timestamp: new Date().toISOString(),
    overallStatus,
    coverage: coverageReport,
    summary: {
      totalFindings: allFindings.length,
      critical: criticalCount,
      high: highCount,
      syscallAnomaliesCount: syscallList.length,
      hiddenModulesCount: hiddenList.length,
      artifactsCount: artifactList.length,
      isKernelTainted: taintAssessed ? Boolean(taintAssessment.isTainted) : null,
      fullyAssessed
    },
    findings: allFindings,
    taintAssessment: taintAssessment || {
      isTainted: null,
      taintValue: null,
      activeFlagsCount: 0,
      flags: [],
      riskAssessment: 'UNKNOWN'
    }
  };
}
