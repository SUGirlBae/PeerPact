import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';

export const PINNED_RELEASE_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAgcPQJu0OJj0nW0cafsyTb2z7bUhBuwf52Uf4GmnXLbQ=
-----END PUBLIC KEY-----
`;

export const RELEASE_ASSET_NAME_PATTERN = /^peerpact-(?:v[0-9A-Za-z._-]+-)?(?:plugin\.tar\.gz|windows-x86_64\.zip|linux-x86_64\.tar\.gz|linux-aarch64\.tar\.gz|darwin-arm64\.tar\.gz|darwin-x86_64\.tar\.gz)$|^get\.(?:sh|ps1)$/;
const DEFAULT_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30_000;
const RELEASE_WORKFLOW_PATH = '.github/workflows/release.yml';
const TOKEN_REF_PATTERN = /^(?:refs\/tags\/|refs\/heads\/|v?\d)/;

function coded(code, message, cause) {
  const error = new Error(message, cause ? { cause } : undefined);
  error.code = code;
  return error;
}

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function releasePublicKey(options) {
  const env = options.env ?? process.env;
  let pem = options.publicKeyPem;
  if (pem === undefined || pem === null || pem === '') pem = env?.PEERPACT_RELEASE_PUBKEY;
  if ((pem === undefined || pem === null || pem === '') && env?.PEERPACT_RELEASE_PUBKEY_FILE) {
    try {
      pem = fs.readFileSync(env.PEERPACT_RELEASE_PUBKEY_FILE, 'utf8');
    } catch (error) {
      throw coded('invalid_release_public_key', `Cannot read release public key: ${error.message}`, error);
    }
  }
  if (pem === undefined || pem === null || pem === '') pem = PINNED_RELEASE_PUBLIC_KEY_PEM;
  if (typeof pem !== 'string' || !pem.includes('-----BEGIN PUBLIC KEY-----') || pem.includes('PRIVATE KEY')) {
    throw coded('invalid_release_public_key', 'Release trust requires an Ed25519 public SPKI PEM, never a private key');
  }
  try {
    const key = createPublicKey(pem);
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('key is not Ed25519');
    return key;
  } catch (error) {
    throw coded('invalid_release_public_key', `Invalid Ed25519 release public key: ${error.message}`, error);
  }
}

function parseSums(sumsText) {
  if (typeof sumsText !== 'string') throw coded('invalid_sha256sums', 'SHA256SUMS must be UTF-8 text');
  const entries = new Map();
  for (const line of sumsText.split(/\r?\n/)) {
    if (line === '') continue;
    const match = /^([0-9a-fA-F]{64})[ \t]+[* ]?([^\r\n]+)$/.exec(line);
    const name = match?.[2];
    if (!match || !name || name !== name.trim() || !RELEASE_ASSET_NAME_PATTERN.test(name)) {
      throw coded('invalid_sha256sums', `Invalid or disallowed SHA256SUMS entry: ${line}`);
    }
    if (entries.has(name)) throw coded('invalid_sha256sums', `Duplicate SHA256SUMS entry: ${name}`);
    entries.set(name, match[1].toLowerCase());
  }
  if (entries.size === 0) throw coded('invalid_sha256sums', 'SHA256SUMS contains no release assets');
  return entries;
}

function parseEnvelope(sigText) {
  let envelope;
  try {
    envelope = JSON.parse(sigText);
  } catch (error) {
    throw coded('invalid_release_signature', `SHA256SUMS.sig is not valid JSON: ${error.message}`, error);
  }
  const keys = envelope && typeof envelope === 'object' && !Array.isArray(envelope) ? Object.keys(envelope).sort() : [];
  if (JSON.stringify(keys) !== JSON.stringify(['repo', 'schemaVersion', 'sha256sumsSha256', 'signature', 'tag'])
    || envelope.schemaVersion !== 1
    || typeof envelope.repo !== 'string'
    || typeof envelope.tag !== 'string'
    || !/^[a-f0-9]{64}$/.test(envelope.sha256sumsSha256)
    || typeof envelope.signature !== 'string') {
    throw coded('invalid_release_signature', 'Invalid SHA256SUMS.sig schema');
  }
  const signature = Buffer.from(envelope.signature, 'base64');
  if (signature.length !== 64 || signature.toString('base64') !== envelope.signature) {
    throw coded('invalid_release_signature', 'Release signature must be canonical base64 Ed25519');
  }
  return { envelope, signature };
}

// Independent authority: explicitly pinned public key, canonical signed fields.
export function verifyExternalCatalog(raw, { repo, publicKeyPem, manifestUrl } = {}) {
  const keys = raw && typeof raw === 'object' && !Array.isArray(raw) ? Object.keys(raw).sort() : [];
  if (JSON.stringify(keys) !== JSON.stringify(['commit', 'expiresAtMs', 'manifestUrl', 'repo', 'schemaVersion', 'sha256sumsSha256', 'signature', 'tag'])
    || raw.schemaVersion !== 1 || raw.manifestUrl !== manifestUrl || !Number.isSafeInteger(raw.expiresAtMs)
    || raw.expiresAtMs <= Date.now() || raw.expiresAtMs > Date.now() + 30 * 86400000 || raw.repo !== repo || !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(repo || '')
    || typeof raw.tag !== 'string' || !/^v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/.test(raw.tag)
    || !/^[a-f0-9]{40}$/.test(raw.commit) || !/^[a-f0-9]{64}$/.test(raw.sha256sumsSha256)
    || typeof raw.signature !== 'string' || typeof publicKeyPem !== 'string' || !publicKeyPem.trim()) {
    throw coded('invalid_external_catalog', 'Invalid external catalog schema or authority');
  }
  const signature = Buffer.from(raw.signature, 'base64');
  if (signature.length !== 64 || signature.toString('base64') !== raw.signature) {
    throw coded('invalid_external_catalog', 'External catalog signature is not canonical Ed25519');
  }
  const canonical = `peerpact-external-release-v1\nrepo=${raw.repo}\ntag=${raw.tag}\ncommit=${raw.commit}\nmanifestUrl=${raw.manifestUrl}\nexpiresAtMs=${raw.expiresAtMs}\nsha256sums=${raw.sha256sumsSha256}\n`;
  if (!verify(null, Buffer.from(canonical, 'utf8'), releasePublicKey({publicKeyPem, env: {}}), signature)) {
    throw coded('external_catalog_signature_invalid', 'External catalog signature is invalid');
  }
  return { ...raw, catalogDigest: digest(Buffer.from(canonical, 'utf8')) };
}

export function verifyReleaseTrust(options = {}) {
  const assetName = options.assetName;
  if (typeof assetName !== 'string' || !RELEASE_ASSET_NAME_PATTERN.test(assetName)) {
    throw coded('asset_not_allowed', `Release asset is not allowlisted: ${assetName}`);
  }
  const entries = parseSums(options.sumsText ?? options.sha256sumsText);
  const { envelope, signature } = parseEnvelope(options.sigText ?? options.signatureJson);
  if (envelope.repo !== options.repo) throw coded('release_repo_mismatch', `Release repository mismatch: ${envelope.repo}`);
  if (envelope.tag !== options.tag) throw coded('release_tag_mismatch', `Release tag mismatch: ${envelope.tag}`);
  const sumsBuffer = Buffer.from(options.sumsText ?? options.sha256sumsText, 'utf8');
  const sumsDigest = digest(sumsBuffer);
  if (envelope.sha256sumsSha256 !== sumsDigest) {
    throw coded('release_sums_digest_mismatch', 'Signed SHA256SUMS digest does not match the supplied checksums');
  }
  const message = `peerpact-release-v1\nrepo=${envelope.repo}\ntag=${envelope.tag}\nsha256sums=${envelope.sha256sumsSha256}\n${options.sumsText ?? options.sha256sumsText}`;
  let signatureValid = false;
  try {
    signatureValid = verify(null, Buffer.from(message, 'utf8'), releasePublicKey(options), signature);
  } catch (error) {
    if (error?.code) throw error;
    throw coded('release_signature_invalid', `Release signature verification failed: ${error.message}`, error);
  }
  if (!signatureValid) throw coded('release_signature_invalid', 'SHA256SUMS.sig Ed25519 signature is invalid');

  const expected = entries.get(assetName);
  if (!expected) throw coded('missing_asset_checksum', `SHA256SUMS has no entry for ${assetName}`);
  const asset = Buffer.isBuffer(options.asset) ? options.asset : Buffer.from(options.asset ?? []);
  const assetDigest = digest(asset);
  if (assetDigest !== expected) throw coded('asset_sha256_mismatch', `SHA-256 checksum mismatch for ${assetName}`);
  return {
    ok: true,
    repo: envelope.repo,
    tag: envelope.tag,
    assetName,
    assetDigest,
    sha256sumsSha256: sumsDigest,
  };
}

function normalizeTag(value) {
  return String(value || '').replace(/^refs\/tags\//, '').replace(/^v/, '');
}

function normalizeWorkflow(repo, value) {
  const input = String(value || '').replace(/^https?:\/\/github\.com\//i, '').replace(/^\.\//, '');
  if (input.startsWith(`${repo}/`)) return input;
  return `${repo}/${input}`;
}

function normalizeGitHubUri(value) {
  return String(value || '').replace(/^https?:\/\/(?:www\.)?github\.com\//i, '').replace(/^\.\//, '');
}

function validateAttestationClaims(rawOutput, options) {
  let parsed;
  try {
    parsed = JSON.parse(String(rawOutput));
  } catch (error) {
    throw coded('attestation_malformed', `gh attestation output is not valid JSON: ${error.message}`, error);
  }
  const claims = Array.isArray(parsed) ? parsed : parsed && typeof parsed === 'object' ? [parsed] : null;
  if (!claims || claims.length === 0) throw coded('attestation_malformed', 'Attestation output contains no verification results');
  const expectedRepo = options.repo;
  const expectedWorkflow = normalizeWorkflow(expectedRepo, options.expectedWorkflow ?? `${expectedRepo}/${RELEASE_WORKFLOW_PATH}`);
  const expectedDigest = typeof options.expectedDigest === 'string' ? options.expectedDigest.toLowerCase() : null;
  if (!expectedDigest || !/^[a-f0-9]{64}$/.test(expectedDigest)) throw coded('attestation_malformed', 'An expected SHA-256 subject digest is required');
  const expectedTag = options.expectedTag ? normalizeTag(options.expectedTag) : null;
  const expectedCommit = options.expectedCommit ? String(options.expectedCommit).toLowerCase() : null;
  if (typeof options.expectedCommit === 'string' && options.expectedCommit !== '' && !/^[a-f0-9]{40}$/.test(expectedCommit)) {
    throw coded('attestation_commit_invalid', `Expected release commit must be a full 40-hex SHA: ${options.expectedCommit}`);
  }
  if (options.requireCommit === true && !expectedCommit) {
    throw coded('attestation_commit_invalid', 'Attestation verification requires an explicit 40-hex expected commit');
  }
  const [expectedOwner, expectedName] = expectedRepo.split('/');

  for (const claim of claims) {
    const result = claim?.verificationResult;
    const statement = result?.statement;
    const certificate = result?.signature?.certificate;
    if (!claim || typeof claim !== 'object' || !result || typeof result !== 'object'
      || !statement || typeof statement !== 'object'
      || !Array.isArray(statement.subject) || statement.subject.length === 0
      || !certificate || typeof certificate !== 'object') {
      throw coded('attestation_malformed', 'gh attestation result lacks verificationResult statement/certificate');
    }
    const subjectDigests = new Set();
    for (const subject of statement.subject) {
      const sha256 = subject?.digest?.sha256;
      if (typeof sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(sha256)) {
        throw coded('attestation_malformed', 'Attestation subject digest is malformed');
      }
      subjectDigests.add(sha256.toLowerCase());
    }
    if (!subjectDigests.has(expectedDigest)) {
      throw coded('attestation_digest_mismatch', 'Attestation subject SHA-256 does not match the release asset digest');
    }

    // Support both gh attestation schema fields (buildSignerUri/subjectAlternativeName)
    // and gh's documented githubWorkflowRef field. Every present claim must agree.
    const signerCandidates = [
      claim.workflow,
      certificate.githubWorkflowRef,
      certificate.buildSignerUri,
      certificate.subjectAlternativeName,
    ].filter((value) => typeof value === 'string' && value.includes('.github/workflows/'));
    const workflowClaims = new Set();
    const refClaims = [];
    const repositoryClaims = new Set();
    let hasSignerClaim = false;
    for (const candidate of signerCandidates) {
      hasSignerClaim = true;
      const normalizedUri = normalizeGitHubUri(candidate);
      const at = normalizedUri.lastIndexOf('@');
      const pathPart = at === -1 ? normalizedUri : normalizedUri.slice(0, at);
      const repoFromUri = pathPart.split('/.github/workflows/')[0];
      repositoryClaims.add(repoFromUri);
      workflowClaims.add(normalizeWorkflow(expectedRepo, pathPart));
      if (at !== -1) refClaims.push(normalizedUri.slice(at + 1));
    }
    if (!hasSignerClaim) {
      throw coded('attestation_identity_mismatch', `Attestation does not name a signer workflow for ${expectedWorkflow}`);
    }
    if (workflowClaims.size !== 1 || !workflowClaims.has(expectedWorkflow)) {
      throw coded('attestation_identity_mismatch', `Attestation signer workflow does not match ${expectedWorkflow}`);
    }
    if (typeof claim.repository === 'string') repositoryClaims.add(claim.repository);
    for (const uri of [certificate.sourceRepositoryUri, certificate.buildSourceRepositoryUri]) {
      if (typeof uri === 'string' && /github\.com\//i.test(uri)) repositoryClaims.add(normalizeGitHubUri(uri).replace(/\/+$/, ''));
    }
    if (certificate.sourceRepositoryOwner !== undefined && certificate.sourceRepositoryName !== undefined) {
      repositoryClaims.add(`${certificate.sourceRepositoryOwner}/${certificate.sourceRepositoryName}`);
    }
    if (repositoryClaims.size === 0) {
      throw coded('attestation_identity_mismatch', `Attestation does not name a repository for ${expectedRepo}`);
    }
    if (repositoryClaims.size !== 1 || !repositoryClaims.has(expectedRepo)) {
      throw coded('attestation_identity_mismatch', `Attestation repository does not match ${expectedRepo}`);
    }
    if (certificate.sourceRepositoryOwner !== undefined && certificate.sourceRepositoryOwner !== expectedOwner) {
      throw coded('attestation_identity_mismatch', `Attestation repository owner does not match ${expectedOwner}`);
    }
    if (certificate.sourceRepositoryName !== undefined && certificate.sourceRepositoryName !== expectedName) {
      throw coded('attestation_identity_mismatch', `Attestation repository name does not match ${expectedName}`);
    }
    if (expectedTag) {
      for (const ref of [certificate.sourceRepositoryRef, claim.ref, claim.tag]) {
        if (typeof ref === 'string') refClaims.push(ref);
      }
      if (refClaims.length > 0 && !refClaims.every((ref) => normalizeTag(ref) === expectedTag)) {
        throw coded('attestation_ref_mismatch', `Attestation ref/tag does not match ${options.expectedTag}`);
      }
      if (refClaims.length === 0) {
        throw coded('attestation_ref_mismatch', `Attestation does not carry a matching ref for ${options.expectedTag}`);
      }
    }

    if (expectedCommit) {
      const commits = [
        certificate.githubWorkflowSha,
        certificate.sourceRepositoryDigest,
        certificate.buildSignerDigest,
      ].filter((value) => typeof value === 'string').map((value) => value.toLowerCase());
      if (commits.length === 0) {
        throw coded('attestation_identity_mismatch', `Attestation does not carry a commit SHA for ${options.expectedCommit}`);
      }
      const matched = commits.every((item) => /^[a-f0-9]{40}$/.test(item) && item === expectedCommit);
      if (!matched) {
        throw coded('attestation_identity_mismatch', `Attestation commit does not match ${options.expectedCommit}`);
      }
    }
  }
  return { verified: true, repo: expectedRepo, workflow: expectedWorkflow, digest: expectedDigest };
}

export function verifyGhAttestation(options = {}) {
  if (typeof options.assetPath !== 'string' || options.assetPath.trim() === '') {
    throw coded('invalid_attestation_request', 'An asset path is required for attestation');
  }
  if (typeof options.repo !== 'string' || !/^[^\s]+\/[^\s]+$/.test(options.repo)) {
    throw coded('invalid_attestation_request', 'A GitHub owner/repository is required for attestation');
  }
  const workflow = normalizeWorkflow(options.repo, options.expectedWorkflow ?? `${options.repo}/${RELEASE_WORKFLOW_PATH}`);
  const run = options.runner ?? options.execFileSyncImpl ?? execFileSync;
  let output;
  try {
    output = run(options.ghPath ?? 'gh', [
      'attestation',
      'verify',
      options.assetPath,
      '--repo',
      options.repo,
      '--signer-workflow',
      workflow,
      '--format',
      'json',
    ], {
      shell: false,
      encoding: 'utf8',
      timeout: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      windowsHide: true,
    });
  } catch (error) {
    throw coded('attestation_verification_failed', `gh attestation verification failed: ${error.message}`, error);
  }
  return validateAttestationClaims(output, { ...options, expectedWorkflow: workflow });
}

export function shouldRequireAttestation(options = {}, loopback = false) {
  if (options.requireAttestation === true) return true;
  if (loopback) return false;
  return true;
}

async function cancelBody(body, reason) {
  try {
    if (typeof body?.cancel === 'function') await body.cancel(reason);
    else if (typeof body?.destroy === 'function') body.destroy(reason);
  } catch {
    // Cancellation is best-effort after the fail-closed result has been decided.
  }
}

export async function readStreamWithByteCap(response, options = {}) {
  const maxBytes = options.maxBytes ?? options.maxArchiveBytes ?? DEFAULT_MAX_ARCHIVE_BYTES;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) throw coded('invalid_archive_size_cap', 'Archive byte cap must be a positive integer');
  const contentLength = response?.headers?.get?.('content-length')
    ?? response?.headers?.['content-length']
    ?? response?.headers?.['Content-Length'];
  if (contentLength !== null && contentLength !== undefined && contentLength !== '') {
    const declared = Number(contentLength);
    if (!Number.isSafeInteger(declared) || declared < 0) throw coded('invalid_content_length', 'Invalid archive Content-Length');
    if (declared > maxBytes) {
      await cancelBody(response?.body, coded('archive_size_exceeded', 'Declared archive size exceeds cap'));
      throw coded('archive_size_exceeded', `Archive Content-Length ${declared} exceeds ${maxBytes} bytes`);
    }
  }

  const body = response?.body ?? response;
  let read;
  let cancel;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    read = () => reader.read();
    cancel = (reason) => reader.cancel(reason);
  } else if (body && typeof body[Symbol.asyncIterator] === 'function') {
    const iterator = body[Symbol.asyncIterator]();
    read = () => iterator.next();
    cancel = async (reason) => {
      if (typeof iterator.return === 'function') await iterator.return();
      else if (typeof body.destroy === 'function') body.destroy(reason);
    };
  } else {
    throw coded('response_body_unstreamable', 'Release response must expose a readable stream; arrayBuffer is forbidden');
  }

  const chunks = [];
  let total = 0;
  let timer = null;
  let timedOut = false;
  const timeout = new Promise((_, reject) => {
    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => {
        timedOut = true;
        reject(coded('archive_timeout', `Archive stream exceeded ${timeoutMs}ms`));
      }, timeoutMs);
    }
  });
  const abortSignal = options.signal;
  let abortReject = null;
  let abortHandler = null;
  const abortPromise = new Promise((_, reject) => {
    abortReject = reject;
  });
  if (abortSignal?.aborted) {
    abortReject(abortSignal.reason?.code ? abortSignal.reason : coded('release_download_aborted', 'Release download was aborted'));
  } else if (abortSignal && typeof abortSignal.addEventListener === 'function') {
    abortHandler = () => abortReject(abortSignal.reason?.code ? abortSignal.reason : coded('release_download_aborted', 'Release download was aborted'));
    abortSignal.addEventListener('abort', abortHandler, { once: true });
  }
  const abortReason = () => timedOut
    ? coded('archive_timeout', `Archive stream exceeded ${timeoutMs}ms`)
    : coded('archive_size_exceeded', `Archive exceeds ${maxBytes} bytes`);
  try {
    while (true) {
      const { done, value } = await Promise.race([read(), timeout, abortPromise]);
      if (done) break;
      const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
      if (chunk.length > maxBytes - total) {
        const error = coded('archive_size_exceeded', `Archive stream exceeds ${maxBytes} bytes`);
        await Promise.resolve(cancel(error)).catch(() => {});
        throw error;
      }
      chunks.push(chunk);
      total += chunk.length;
    }
    return Buffer.concat(chunks, total);
  } catch (error) {
    await Promise.resolve(cancel(abortReason())).catch(() => {});
    if (timedOut || error?.code === 'archive_timeout') {
      throw error?.code === 'archive_timeout' ? error : abortReason();
    }
    throw error;
  } finally {
    if (timer !== null) clearTimeout(timer);
    if (abortSignal && abortHandler) abortSignal.removeEventListener('abort', abortHandler);
  }
}
