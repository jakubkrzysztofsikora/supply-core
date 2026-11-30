import { spawn } from 'node:child_process';

const MAX_BYTES = 1024 * 1024;

export async function call({
  binary = 'supply-core',
  options = [],
  target,
  method,
  args = [],
  signal,
  onDiagnostic,
}) {
  if (!Array.isArray(args)) throw new TypeError('Enclave arguments must be an array');
  const payload = JSON.stringify(args);
  if (Buffer.byteLength(payload) > MAX_BYTES) throw new RangeError('Enclave arguments exceed the limit');

  return new Promise((resolve, reject) => {
    const child = spawn(binary, ['enclave', 'call', ...options, '--arguments-file', '-', '--', target, method], {
      stdio: ['pipe', 'pipe', 'pipe'],
      signal,
      windowsHide: true,
    });
    const result = [];
    const diagnostics = [];
    let size = 0;
    let overflow = false;

    const receive = (chunks) => (chunk) => {
      size += chunk.length;
      if (size > MAX_BYTES) {
        overflow = true;
        child.kill();
      } else if (!overflow) {
        chunks.push(chunk);
      }
    };
    child.stdout.on('data', receive(result));
    child.stderr.on('data', receive(diagnostics));
    child.stdin.on('error', (error) => {
      // The CLI can close stdin early when its arguments are invalid.
      if (error.code !== 'EPIPE') reject(error);
    });
    child.once('error', reject);
    child.once('close', (code) => {
      if (overflow) return reject(new RangeError('Enclave output exceeds the limit'));
      const messages = Buffer.concat(diagnostics).toString('utf8');
      try {
        if (messages && onDiagnostic) onDiagnostic(messages);
        if (code !== 0) {
          const error = new Error('Enclave call failed');
          error.exitCode = code;
          return reject(error);
        }
        return resolve(JSON.parse(Buffer.concat(result).toString('utf8')));
      } catch (error) {
        return reject(error);
      }
    });
    child.stdin.end(payload);
  });
}
