let wasm;
const enc = new TextEncoder();
const dec = new TextDecoder();

async function load() {
  if (wasm) return;
  const response = await fetch('/vesper.wasm', { cache: 'no-store' });
  if (!response.ok) throw new Error('Could not load the Rust WebAssembly module.');
  const result = await WebAssembly.instantiateStreaming(response, {});
  wasm = result.instance.exports;
  if (wasm.vesper_webcrypto_abi_version() !== 1) throw new Error('Unsupported cryptography ABI.');
}
function random(length) {
  const out = new Uint8Array(length);
  for (let at = 0; at < length; at += 65536) crypto.getRandomValues(out.subarray(at, Math.min(at + 65536, length)));
  return out;
}
function invoke(name, values, capacity) {
  const allocated = [];
  try {
    const args = values.map(value => {
      const isText = typeof value === 'string';
      const data = isText ? enc.encode(value) : value;
      const size = Math.max(1, data.length); const ptr = wasm.vesper_alloc(size);
      if (!ptr) { if (isText) data.fill(0); throw new Error('Cryptography input exceeds the memory limit.'); }
      allocated.push([ptr, size]);
      try { new Uint8Array(wasm.memory.buffer, ptr, data.length).set(data); }
      finally { if (isText) data.fill(0); }
      return [ptr, data.length];
    });
    const out = wasm.vesper_alloc(capacity);
    if (!out) throw new Error('Cryptography output exceeds the memory limit.');
    allocated.push([out, capacity]);
    const n = wasm[name](...args.flat(), out, capacity);
    if (n < 0) throw new Error(`${name} failed (code ${n}).`);
    return new Uint8Array(wasm.memory.buffer, out, n).slice();
  } finally {
    for (const [ptr, cap] of allocated.reverse()) {
      new Uint8Array(wasm.memory.buffer, ptr, cap).fill(0);
      wasm.vesper_dealloc(ptr, cap);
    }
  }
}
function fingerprint(bytes) { return [...bytes].map(b => b.toString(16).padStart(2, '0')).join(''); }

async function run(kind, data) {
  await load();
  switch (kind) {
    case 'keygen': { const entropy = random(96); try { return invoke('vesper_keygen', [enc.encode(data.identity), entropy], 12000); } finally { entropy.fill(0); } }
    case 'vault-create': { const entropy = random(28); try { return invoke('vesper_vault_create', [data.keys, data.password, entropy], 20000); } finally { entropy.fill(0); data.keys.fill(0); } }
    case 'vault-open': return invoke('vesper_vault_open', [data.vault, data.password], 12000);
    case 'key-identity': return dec.decode(invoke('vesper_key_identity', [data.keys], 512));
    case 'contact-export': try { return invoke('vesper_contact_export', [data.keys], 5000); } finally { data.keys.fill(0); }
    case 'contact-inspect': {
      const value = invoke('vesper_contact_inspect', [data.bundle], 512);
      const split = value.indexOf(0);
      if (split < 1 || value.length !== split + 33) throw new Error('Invalid contact bundle.');
      return { identity: dec.decode(value.subarray(0, split)), fingerprint: fingerprint(value.subarray(split + 1)) };
    }
    case 'seal': { const entropy = random(120); try { return invoke('vesper_seal', [data.keys, data.contact, data.plaintext, entropy], data.plaintext.length * 2 + 20000); } finally { entropy.fill(0); data.keys.fill(0); } }
    case 'inspect': {
      const value = invoke('vesper_inspect', [data.envelope], 1024);
      const split = value.indexOf(0);
      if (split < 1 || value.length !== split + 33) throw new Error('Invalid signature or Vesper Veil message.');
      return { identity: dec.decode(value.subarray(0, split)), fingerprint: fingerprint(value.subarray(split + 1)) };
    }
    case 'open': {
      const fp = Uint8Array.from(data.fingerprint.match(/.{2}/g).map(x => parseInt(x, 16)));
      try { return invoke('vesper_open', [data.envelope, data.keys, fp], 14 * 1024 * 1024); } finally { data.keys.fill(0); }
    }
    default: throw new Error('Unknown cryptography request.');
  }
}

self.onmessage = async event => {
  const { id, kind, data } = event.data;
  try {
    const result = await run(kind, data);
    if (result instanceof Uint8Array) self.postMessage({ id, result }, [result.buffer]);
    else self.postMessage({ id, result });
  } catch (error) {
    self.postMessage({ id, error: error?.message || 'Kryptografiefehler.' });
  } finally {
    if (data && typeof data === 'object') {
      if (data.keys instanceof Uint8Array) data.keys.fill(0);
      if (data.plaintext instanceof Uint8Array) data.plaintext.fill(0);
      if (data.bundle instanceof Uint8Array) data.bundle.fill(0);
      if (typeof data.password === 'string') data.password = '';
      if (typeof data.plaintext === 'string') data.plaintext = '';
    }
  }
};
