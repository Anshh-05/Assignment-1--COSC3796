// client.js
const net = require('net');
const fs = require('fs');
const readline = require('readline');
const crypto = require('crypto');

if (process.argv.length < 3) {
  console.log('Usage: node client.js <YourName>');
  process.exit(1);
}

const NAME = process.argv[2];
const SERVER_PORT = 9000;
const SERVER_HOST = '127.0.0.1';
const MSG_FILE = `messages_${NAME}.json`;

// generate RSA keypair
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
});

const socket = net.createConnection({ port: SERVER_PORT, host: SERVER_HOST }, () => {
  console.log(`[${NAME}] Connected to server.`);
  // register with server
  sendJSON({ type: 'register', name: NAME, publicKey });
});

socket.setEncoding('utf8');
socket._buffer = '';

function sendJSON(obj) {
  socket.write(JSON.stringify(obj) + '\n');
}

const peerPublicKeys = {}; // name -> PEM
const sessionKeys = {};    // name -> Buffer (AES key)

// simple messages.json append helper
function appendMessageLog(entry) {
  let arr = [];
  if (fs.existsSync(MSG_FILE)) {
    try { arr = JSON.parse(fs.readFileSync(MSG_FILE, 'utf8') || '[]'); } catch(e) { arr = []; }
  }
  arr.push(entry);
  fs.writeFileSync(MSG_FILE, JSON.stringify(arr, null, 2));
}

socket.on('data', (chunk) => {
  socket._buffer += chunk;
  const lines = socket._buffer.split('\n');
  socket._buffer = lines.pop();
  for (const line of lines) {
    if (!line.trim()) continue;
    let msg;
    try { msg = JSON.parse(line); } catch (e) { console.error('Bad JSON:', line); continue; }
    handleServerMessage(msg);
  }
});

socket.on('close', () => {
  console.log(`[${NAME}] Disconnected from server.`);
  process.exit(0);
});

socket.on('error', (e) => {
  console.error(`[${NAME}] Socket error:`, e.message);
});

// handle messages from server
function handleServerMessage(msg) {
  if (msg.type === 'publicKeys') {
    Object.assign(peerPublicKeys, msg.data);
    delete peerPublicKeys[NAME]; // remove self if present
    console.log(`[${NAME}] Updated peers:`, Object.keys(peerPublicKeys));
    return;
  }

  if (msg.type === 'sessionKey') {
    const { from, encryptedKey } = msg;
    try {
      const encBuf = Buffer.from(encryptedKey, 'base64');
      const sessionKey = crypto.privateDecrypt(
        { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        encBuf
      );
      sessionKeys[from] = sessionKey;
      console.log(`[${NAME}] Received session key from ${from} — stored.`);
      appendMessageLog({ direction: 'received', type: 'sessionKey', from, to: NAME, note: 'session key received' });
    } catch (e) {
      console.error(`[${NAME}] Failed to decrypt session key from ${from}:`, e.message);
    }
    return;
  }

  if (msg.type === 'message') {
    const { from, ciphertext, iv, authTag } = msg;
    console.log(`\n[${NAME}] Encrypted message (from ${from}): ${ciphertext}`);
    try {
      const key = sessionKeys[from];
      if (!key) { console.error(`[${NAME}] No session key for ${from}. Cannot decrypt.`); return; }
      const ivBuf = Buffer.from(iv, 'base64');
      const ctBuf = Buffer.from(ciphertext, 'base64');
      const tagBuf = Buffer.from(authTag, 'base64');
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, ivBuf);
      decipher.setAuthTag(tagBuf);
      let pt = decipher.update(ctBuf, undefined, 'utf8');
      pt += decipher.final('utf8');
      console.log(`[${NAME}] Decrypted message from ${from}: ${pt}`);
      appendMessageLog({ direction: 'received', from, to: NAME, ciphertext, iv, authTag, plaintext: pt });
    } catch (e) {
      console.error(`[${NAME}] Decryption error:`, e.message);
    }
    return;
  }

  if (msg.type === 'error') {
    console.error(`[${NAME}] Server error:`, msg.message);
    return;
  }
}

// CLI
const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: `${NAME}> ` });
console.log(`Commands:
  /peers               -> list peers
  /key <peer>          -> generate AES session key and send (encrypted) to <peer>
  /msg <peer> <text>   -> send AES-encrypted message to <peer>
  /help                -> this help
  Ctrl+C               -> exit
`);
rl.prompt();

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) { rl.prompt(); return; }

  if (trimmed === '/peers') {
    console.log('Known peers:', Object.keys(peerPublicKeys));
    rl.prompt();
    return;
  }

  if (trimmed.startsWith('/key ')) {
    const parts = trimmed.split(' ');
    const peer = parts[1];
    if (!peer) { console.log('Usage: /key <peer>'); rl.prompt(); return; }
    const peerPub = peerPublicKeys[peer];
    if (!peerPub) { console.log(`No public key known for ${peer}`); rl.prompt(); return; }
    const sessionKey = crypto.randomBytes(32);
    const enc = crypto.publicEncrypt(
      { key: peerPub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      sessionKey
    );
    sessionKeys[peer] = sessionKey;
    sendJSON({ type: 'sessionKey', from: NAME, to: peer, encryptedKey: enc.toString('base64') });
    console.log(`[${NAME}] Sent session key to ${peer} (encrypted with ${peer}'s public key).`);
    appendMessageLog({ direction: 'sent', type: 'sessionKey', from: NAME, to: peer, note: 'session key sent' });
    rl.prompt();
    return;
  }

  if (trimmed.startsWith('/msg ')) {
    const firstSpace = trimmed.indexOf(' ');
    const secondSpace = trimmed.indexOf(' ', firstSpace + 1);
    if (secondSpace === -1) { console.log('Usage: /msg <peer> <text>'); rl.prompt(); return; }
    const peer = trimmed.substring(firstSpace + 1, secondSpace);
    const text = trimmed.substring(secondSpace + 1);
    if (!sessionKeys[peer]) { console.log(`No session key with ${peer}. Use /key ${peer} first.`); rl.prompt(); return; }
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', sessionKeys[peer], iv);
    const ct = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    sendJSON({ type: 'message', from: NAME, to: peer, ciphertext: ct.toString('base64'), iv: iv.toString('base64'), authTag: tag.toString('base64') });
    console.log(`[${NAME}] Sent encrypted message to ${peer}.`);
    appendMessageLog({ direction: 'sent', from: NAME, to: peer, ciphertext: ct.toString('base64'), iv: iv.toString('base64'), authTag: tag.toString('base64'), plaintext: text });
    rl.prompt();
    return;
  }

  if (trimmed === '/help') {
    console.log('See commands above.');
    rl.prompt();
    return;
  }

  console.log('Unknown command. Type /help');
  rl.prompt();
});
