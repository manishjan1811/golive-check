import tls from 'node:tls';
import net from 'node:net';

const REASONS = {
  CERT_HAS_EXPIRED: 'the certificate has expired',
  CERT_NOT_YET_VALID: 'the certificate is not valid yet',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'the certificate is self-signed',
  SELF_SIGNED_CERT_IN_CHAIN: 'the certificate chain has a self-signed certificate',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'the certificate chain is incomplete (an intermediate certificate is missing)',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'the certificate chain is incomplete (an intermediate certificate is missing)',
  ERR_TLS_CERT_ALTNAME_INVALID: 'the certificate is for a different domain',
};

export function certProblem(code) {
  return REASONS[code] || `the certificate is not trusted (${code})`;
}

/** Connect once and read the certificate. Never throws. */
export function certInfo(host, port = 443, timeout = 10000) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => {
      if (!done) {
        done = true;
        resolve(v);
      }
    };
    const socket = tls.connect(
      {
        host,
        port,
        servername: net.isIP(host) ? undefined : host,
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
      },
      () => {
        const c = socket.getPeerCertificate() || {};
        finish({
          ok: true,
          authorized: socket.authorized,
          error: socket.authorizationError ? String(socket.authorizationError) : null,
          protocol: socket.getProtocol(),
          validTo: c.valid_to ? new Date(c.valid_to) : null,
          validFrom: c.valid_from ? new Date(c.valid_from) : null,
          issuer: c.issuer?.O || c.issuer?.CN || 'unknown',
          subject: c.subject?.CN || '',
        });
        socket.end();
      },
    );
    socket.setTimeout(timeout, () => {
      socket.destroy();
      finish({ ok: false, error: 'timed out' });
    });
    socket.on('error', (e) => finish({ ok: false, error: e.code || e.message }));
  });
}

/** Does the server still accept TLS 1.0 or 1.1? Never throws. */
export function acceptsOldTls(host, port = 443, timeout = 8000) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => {
      if (!done) {
        done = true;
        resolve(v);
      }
    };
    let socket;
    try {
      socket = tls.connect(
        {
          host,
          port,
          servername: net.isIP(host) ? undefined : host,
          rejectUnauthorized: false,
          minVersion: 'TLSv1',
          maxVersion: 'TLSv1.1',
          ciphers: 'DEFAULT:@SECLEVEL=0',
        },
        () => {
          finish({ ok: true, accepted: true, protocol: socket.getProtocol() });
          socket.end();
        },
      );
    } catch (e) {
      finish({ ok: false, error: e.code || e.message });
      return;
    }
    socket.setTimeout(timeout, () => {
      socket.destroy();
      finish({ ok: false, error: 'timed out' });
    });
    socket.on('error', (e) => {
      if (/NO_PROTOCOLS_AVAILABLE|NO_CIPHERS_AVAILABLE/.test(`${e.code} ${e.message}`)) finish({ ok: false, error: 'this computer cannot test TLS 1.0' });
      else finish({ ok: true, accepted: false });
    });
  });
}

/** Which HTTP version does the server offer over TLS (h2 or http/1.1)? Never throws. */
export function alpnProtocol(host, port = 443, timeout = 8000) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => {
      if (!done) {
        done = true;
        resolve(v);
      }
    };
    const socket = tls.connect(
      { host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'] },
      () => {
        finish({ ok: true, protocol: socket.alpnProtocol || 'http/1.1' });
        socket.end();
      },
    );
    socket.setTimeout(timeout, () => {
      socket.destroy();
      finish({ ok: false, error: 'timed out' });
    });
    socket.on('error', (e) => finish({ ok: false, error: e.code || e.message }));
  });
}
