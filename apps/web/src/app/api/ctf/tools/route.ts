import { NextRequest, NextResponse } from 'next/server';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  generateDeBruijnPattern,
  findDeBruijnOffset,
  autoIdentifyCipher,
  parseJwt,
  dragXorCrib,
  rsaWeakPrimes,
  findRopGadgets,
  checksec
} from 'vigilante_lib/engine/ctf-tools.js';
import { resolvePathInside } from 'vigilante_lib/engine/config.js';
import { authorizeRequest } from '@/lib/authz';
import { publicErrorMessage } from '@/lib/envelope';
import { readJsonBodyWithLimit } from '@/lib/request-body';

export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  const denied = await authorizeRequest(req, 'ctf:read');
  if (denied) return denied;

  try {
    // CDE-16: streaming cap (hex/base64 binaries ride in the body).
    const parsed = await readJsonBodyWithLimit(req, 16 * 1024 * 1024, { allowInvalidJson: true });
    if (parsed.response) return parsed.response;
    const body = (parsed.body ?? {}) as Record<string, unknown>;
    const tool = body.tool;

    // CDE-17: rsa_factor is CPU-heavy and rop/checksec read files; those
    // require ctf:manage, not viewer-held ctf:read. Light text tools
    // stay ctf:read.
    if (tool === 'rsa_factor' || tool === 'rop' || tool === 'checksec') {
      const manageDenied = await authorizeRequest(req, 'ctf:manage');
      if (manageDenied) return manageDenied;
    }

    if (tool === 'cyclic_generate') {
      const length = Math.min(Math.max(parseInt(String(body.length ?? ''), 10) || 256, 16), 16384);
      const pattern = generateDeBruijnPattern(length);
      return NextResponse.json({ success: true, tool, length, pattern });
    }

    if (tool === 'cyclic_offset') {
      const { pattern, needle } = body;
      if (!needle) {
        return NextResponse.json(
          { success: false, error: 'needle (hex or ascii crash value) is required' },
          { status: 400 }
        );
      }
      if ((pattern !== undefined && (typeof pattern !== 'string' || pattern.length > 16384)) ||
          typeof needle !== 'string' || needle.length > 1024) {
        return NextResponse.json({ success: false, error: 'pattern/needle too large' }, { status: 400 });
      }
      const offset = findDeBruijnOffset(typeof pattern === 'string' ? pattern : undefined, needle);
      return NextResponse.json({ success: true, tool, needle, offset });
    }

    if (tool === 'cipher_identify') {
      const { input } = body;
      if (!input || typeof input !== 'string' || input.length > 65536) {
        return NextResponse.json(
          { success: false, error: 'input string is required for cipher analysis' },
          { status: 400 }
        );
      }
      const candidates = autoIdentifyCipher(input);
      return NextResponse.json({ success: true, tool, input, candidates });
    }

    if (tool === 'jwt_inspect') {
      const { token } = body;
      if (!token || typeof token !== 'string' || token.length > 16384) {
        return NextResponse.json(
          { success: false, error: 'token string is required' },
          { status: 400 }
        );
      }
      const analysis = parseJwt(token);
      return NextResponse.json({ ...analysis, success: true, tool });
    }

    if (tool === 'xor_crib') {
      const { ct1, ct2, crib = 'VIGILANTE{' } = body;
      if (!ct1 || !ct2 || typeof ct1 !== 'string' || typeof ct2 !== 'string' ||
          ct1.length > 262144 || ct2.length > 262144 ||
          typeof crib !== 'string' || crib.length > 1024) {
        return NextResponse.json(
          { success: false, error: 'ct1 and ct2 hex ciphertexts are required' },
          { status: 400 }
        );
      }
      const result = dragXorCrib(ct1, ct2, crib);
      return NextResponse.json({ ...result, success: true, tool, crib });
    }

    if (tool === 'rsa_factor') {
      const { n, e = 65537, method = 'all' } = body;
      // Bound modulus size: factoring cost grows with digit count.
      if (!n || String(n).length > 4096 || String(e).length > 64 ||
          !['all', 'wiener', 'fermat', 'trial_division'].includes(String(method))) {
        return NextResponse.json(
          { success: false, error: 'Modulus n is required for RSA factor analysis' },
          { status: 400 }
        );
      }
      const result = rsaWeakPrimes({ n: String(n), e: String(e), method: String(method) });
      return NextResponse.json({ ...result, success: true, tool });
    }

    if (tool === 'rop') {
      let buf: Buffer | null = null;
      if (typeof body.hexBytes === 'string' && body.hexBytes) {
        buf = Buffer.from(body.hexBytes.replace(/[^0-9a-fA-F]/g, ''), 'hex');
      } else if (typeof body.base64Bytes === 'string' && body.base64Bytes) {
        buf = Buffer.from(body.base64Bytes, 'base64');
      } else if (body.filePath) {
        const allowedBase = path.resolve(process.cwd(), 'ctf-workspace');
        let targetPath: string;
        try {
          targetPath = resolvePathInside(allowedBase, String(body.filePath));
        } catch {
          return NextResponse.json(
            { success: false, error: 'Path traversal: filePath must reside within ctf-workspace' },
            { status: 400 }
          );
        }
        // CDE-16: size-check before reading the whole file into memory.
        const stat = await fs.stat(targetPath).catch(() => null);
        if (!stat || !stat.isFile() || stat.size > 8 * 1024 * 1024) {
          return NextResponse.json(
            { success: false, error: 'filePath must be a regular file of at most 8 MiB within ctf-workspace' },
            { status: 400 }
          );
        }
        buf = await fs.readFile(targetPath);
      }

      if (buf && buf.length > 8 * 1024 * 1024) {
        return NextResponse.json(
          { success: false, error: 'Binary input exceeds the 8 MiB limit' },
          { status: 413 }
        );
      }
      if (!buf || buf.length === 0) {
        return NextResponse.json(
          { success: false, error: 'Binary input required: provide hexBytes, base64Bytes, or a filePath within ctf-workspace' },
          { status: 400 }
        );
      }

      const ropResult = findRopGadgets({ binaryBuffer: buf });
      return NextResponse.json({ ...ropResult, success: true, tool });
    }

    if (tool === 'checksec') {
      let buf: Buffer | null = null;
      if (typeof body.hexBytes === 'string' && body.hexBytes) {
        buf = Buffer.from(body.hexBytes.replace(/[^0-9a-fA-F]/g, ''), 'hex');
      } else if (typeof body.base64Bytes === 'string' && body.base64Bytes) {
        buf = Buffer.from(body.base64Bytes, 'base64');
      } else if (body.filePath) {
        const allowedBase = path.resolve(process.cwd(), 'ctf-workspace');
        let targetPath: string;
        try {
          targetPath = resolvePathInside(allowedBase, String(body.filePath));
        } catch {
          return NextResponse.json(
            { success: false, error: 'Path traversal: filePath must reside within ctf-workspace' },
            { status: 400 }
          );
        }
        // CDE-16: size-check before reading the whole file into memory.
        const stat = await fs.stat(targetPath).catch(() => null);
        if (!stat || !stat.isFile() || stat.size > 8 * 1024 * 1024) {
          return NextResponse.json(
            { success: false, error: 'filePath must be a regular file of at most 8 MiB within ctf-workspace' },
            { status: 400 }
          );
        }
        buf = await fs.readFile(targetPath);
      }

      if (buf && buf.length > 8 * 1024 * 1024) {
        return NextResponse.json(
          { success: false, error: 'Binary input exceeds the 8 MiB limit' },
          { status: 413 }
        );
      }
      if (!buf || buf.length === 0) {
        return NextResponse.json(
          { success: false, error: 'Binary input required: provide hexBytes, base64Bytes, or a filePath within ctf-workspace' },
          { status: 400 }
        );
      }

      const secInfo = await checksec(buf);
      return NextResponse.json({ ...secInfo, success: true, tool });
    }

    return NextResponse.json(
      { success: false, error: `Unknown CTF solver tool: '${tool}'` },
      { status: 400 }
    );
  } catch (err: unknown) {
    return NextResponse.json({ success: false, error: publicErrorMessage(err) }, { status: 500 });
  }
}
