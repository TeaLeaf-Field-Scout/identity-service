import {
  mkdtempSync,
  readFileSync,
  writeFileSync,
  readdirSync,
  unlinkSync,
  rmdirSync,
  realpathSync,
  lstatSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, basename } from 'node:path';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { identities } from '../integration/mtls';

const windows = process.platform === 'win32';
const exe = windows
  ? 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe'
  : 'openssl';
export function disposablePki() {
  if (process.env.NODE_ENV !== 'test') throw Error('Test environment required');
  const parent = realpathSync(tmpdir());
  const dir = mkdtempSync(join(parent, 'tealeaf-isolated-pki-'));
  function cleanup() {
    if (
      dirname(realpathSync(dir)) !== parent ||
      !/^tealeaf-isolated-pki-[a-zA-Z0-9]{6}$/.test(basename(dir)) ||
      lstatSync(dir).isSymbolicLink()
    )
      throw Error('Unexpected test directory');
    for (const file of readdirSync(dir)) unlinkSync(join(dir, file));
    rmdirSync(dir);
  }
  function run(...args: string[]) {
    try {
      execFileSync(exe, args, {
        cwd: dir,
        stdio: 'ignore',
        windowsHide: true,
        timeout: 10000,
      });
    } catch {
      throw Error('Disposable PKI generation failed at ' + args[0]);
    }
  }
  try {
    if (windows) {
      const sid = execFileSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-Command',
          '[Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
        ],
        { encoding: 'utf8', windowsHide: true },
      ).trim();
      if (!/^S-1-[0-9-]+$/.test(sid)) throw Error('Missing current user');
      execFileSync(
        'icacls.exe',
        [dir, '/inheritance:r', '/grant:r', '*' + sid + ':(OI)(CI)F'],
        { stdio: 'ignore', windowsHide: true },
      );
    } else if (lstatSync(dir).mode & 0o077) throw Error('Unrestricted fixture');
    const req = [
      '-new',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-noenc',
      '-subj',
      '/CN=disposable',
    ];
    for (const root of ['ca', 'foreign']) {
      run(
        'req',
        ...req,
        '-x509',
        '-days',
        '2',
        '-addext',
        'basicConstraints=critical,CA:TRUE,pathlen:0',
        '-addext',
        'keyUsage=critical,keyCertSign,cRLSign',
        '-keyout',
        root + '.key',
        '-out',
        root + '.pem',
      );
    }
    let serial = 1;
    function issue(
      name: string,
      san = 'URI:' + identities.Review,
      eku = 'clientAuth',
      ca = 'ca',
      time: string[] = [],
    ) {
      const ext = [
        'basicConstraints=critical,CA:FALSE',
        'keyUsage=critical,digitalSignature',
        'extendedKeyUsage=' + eku,
        'subjectAltName=' + san,
      ].join('\n');
      writeFileSync(join(dir, 'leaf.cnf'), ext + '\n');
      run('req', ...req, '-keyout', name + '.key', '-out', 'request.csr');
      run(
        'x509',
        '-req',
        '-in',
        'request.csr',
        '-CA',
        ca + '.pem',
        '-CAkey',
        ca + '.key',
        '-set_serial',
        String(serial++),
        '-extfile',
        'leaf.cnf',
        '-out',
        name + '.pem',
        ...time,
      );
    }
    const serverSan = 'DNS:localhost,URI:' + identities.Identity;
    issue('server', serverSan, 'serverAuth');
    issue('badServer', serverSan, 'clientAuth');
    for (const name of ['Review', 'Capture', 'Cases', 'Analytics'] as const)
      issue(name, 'URI:' + identities[name]);
    issue('next');
    issue('unknown', 'URI:urn:tealeaf:service:unknown');
    issue(
      'ambiguous',
      'URI:' + identities.Review + ',URI:' + identities.Capture,
    );
    issue('foreignClient', undefined, 'clientAuth', 'foreign');
    issue('wrongUsage', undefined, 'serverAuth');
    issue('expired', undefined, 'clientAuth', 'ca', [
      '-not_before',
      '20000101000000Z',
      '-not_after',
      '20010101000000Z',
    ]);
    issue('future', undefined, 'clientAuth', 'ca', [
      '-not_before',
      '20980101000000Z',
      '-not_after',
      '20990101000000Z',
    ]);
    const file = (name: string) => join(dir, name);
    const read = (name: string) => readFileSync(file(name));
    const pin = (name: string) => ({
      sha256: new X509Certificate(read(name + '.pem')).fingerprint256,
      until: Date.now() + 300000,
    });
    return { dir, file, read, pin, cleanup };
  } catch (e) {
    cleanup();
    throw e;
  }
}
