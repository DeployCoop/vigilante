/**
 * NastyMap GeoIP Resolver
 * Offline IP classification. There is no geolocation database bundled,
 * so coordinates are NEVER invented: unknown ranges return null geo
 * fields marked synthetic:true / runner:'none' (Rule 4). The small
 * known-range table is an approximation and is labelled as such.
 */

// Well-known public ranges (approximate; labelled geoSource below)
const KNOWN_GEO_SUBNETS = [
  { prefix: '8.8.8.', country: 'US', countryCode: 'USA', city: 'Mountain View', lat: 37.4056, lon: -122.0775, isp: 'Google LLC' },
  { prefix: '8.8.4.', country: 'US', countryCode: 'USA', city: 'Mountain View', lat: 37.4056, lon: -122.0775, isp: 'Google LLC' },
  { prefix: '1.1.1.', country: 'AU', countryCode: 'AUS', city: 'Sydney', lat: -33.8688, lon: 151.2093, isp: 'Cloudflare Inc.' },
  { prefix: '9.9.9.', country: 'US', countryCode: 'USA', city: 'Berkeley', lat: 37.8715, lon: -122.2730, isp: 'Quad9 DNS' },
  { prefix: '140.82.112.', country: 'US', countryCode: 'USA', city: 'San Francisco', lat: 37.7749, lon: -122.4194, isp: 'GitHub Inc.' }
];

function parseIpv4(ip) {
  const parts = String(ip).split('.');
  if (parts.length !== 4) return null;
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
  return octets;
}

/**
 * Determines if an IP is private / loopback / link-local / CGNAT /
 * documentation / multicast / otherwise non-routable-public.
 * Invalid input fails closed (true).
 */
export function isPrivateIp(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const s = ip.trim().toLowerCase();
  if (s === 'localhost' || s === '::1' || s === '::') return true;
  if (s.startsWith('::ffff:')) {
    const mapped = s.slice('::ffff:'.length);
    if (parseIpv4(mapped)) return isPrivateIp(mapped);
    return true;
  }
  if (s.includes(':')) {
    // IPv6: fe80::/10 link-local, fc00::/7 ULA, ff00::/8 multicast,
    // 2001:db8::/32 documentation
    if (/^fe[89ab]/.test(s)) return true;
    if (/^f[cd]/.test(s)) return true;
    if (s.startsWith('ff')) return true;
    if (s.startsWith('2001:db8:') || s === '2001:db8::') return true;
    return false;
  }
  const o = parseIpv4(s);
  if (!o) return true; // unparseable: fail closed
  const [a, b, c] = o;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0/24, TEST-NET-1
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

/**
 * Classify an IP. Unknown public ranges return null geo fields —
 * coordinates are not fabricated from a hash.
 */
export function geocodeIp(ip) {
  if (!ip || typeof ip !== 'string') {
    return {
      ip: ip || 'unknown', isPrivate: true, country: null, countryCode: null,
      city: null, lat: null, lon: null, isp: null,
      synthetic: true, runner: 'none', geoSource: 'unknown'
    };
  }
  if (isPrivateIp(ip)) {
    return {
      ip, isPrivate: true, country: null, countryCode: null,
      city: null, lat: null, lon: null, isp: null,
      synthetic: true, runner: 'none', geoSource: 'private-range'
    };
  }
  for (const range of KNOWN_GEO_SUBNETS) {
    if (ip.startsWith(range.prefix)) {
      return {
        ip, isPrivate: false, country: range.country, countryCode: range.countryCode,
        city: range.city, lat: range.lat, lon: range.lon, isp: range.isp,
        synthetic: true, runner: 'none', geoSource: 'known-range-approx'
      };
    }
  }
  return {
    ip, isPrivate: false, country: null, countryCode: null,
    city: null, lat: null, lon: null, isp: null,
    synthetic: true, runner: 'none', geoSource: 'unknown'
  };
}
