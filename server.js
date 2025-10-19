// server.js
const net = require("net");

const PORT = 9000;
const clients = new Map();    // name -> socket
const publicKeys = new Map(); // name -> publicKey PEM

function sendJSON(socket, obj) {
  try {
    socket.write(JSON.stringify(obj) + "\n");
  } catch (e) {
    console.error("sendJSON error", e);
  }
}

function broadcastPublicKeys() {
  const data = Object.fromEntries(publicKeys.entries());
  for (const [, sock] of clients) {
    sendJSON(sock, { type: "publicKeys", data });
  }
}

const server = net.createServer((socket) => {
  socket.setEncoding("utf8");
  socket._buffer = "";

  socket.on("data", (chunk) => {
    socket._buffer += chunk;
    const lines = socket._buffer.split("\n");
    socket._buffer = lines.pop(); // last partial

    for (const line of lines) {
      if (!line.trim()) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch (e) {
        console.error("Invalid JSON from client:", line);
        continue;
      }

      // handle registration
      if (msg.type === "register") {
        const name = msg.name;
        const pub = msg.publicKey;
        clients.set(name, socket);
        publicKeys.set(name, pub);
        socket._name = name;
        console.log(`[Server] Registered client: ${name}`);
        broadcastPublicKeys();
        continue;
      }

      // handle session key forwarding
   if (msg.type === "sessionKey") {
  const { from, to, encryptedKey } = msg;
  console.log(
    `[Server] Session key from ${from} -> ${to}: (encrypted, base64 length ${encryptedKey.length})`
  );

  const dest = clients.get(to);
  if (dest) {
    sendJSON(dest, { type: "sessionKey", from, encryptedKey });
    console.log(`[Server] Forwarded session key from ${from} to ${to}.`);
  } else {
    // if recipient isn't online, tell the sender
    const senderSock = clients.get(from);
    if (senderSock) {
      sendJSON(senderSock, {
        type: "error",
        message: `User ${to} not connected — cannot deliver session key.`,
      });
    }
    console.log(`[Server] Could not deliver session key — ${to} not connected.`);
  }

  continue;
}


      // handle encrypted message forwarding
      if (msg.type === "message") {
        const { from, to, ciphertext, iv, authTag } = msg;
        console.log(
          `[Server] Encrypted message from ${from} -> ${to}: ciphertext(base64 len=${ciphertext.length})`
        );
        const dest = clients.get(to);
        if (dest) {
          sendJSON(dest, { type: "message", from, ciphertext, iv, authTag });
        }
        continue;
      }
    }
  });

  socket.on("close", () => {
    if (socket._name) {
      console.log(`[Server] Client disconnected: ${socket._name}`);
      clients.delete(socket._name);
      publicKeys.delete(socket._name);
      broadcastPublicKeys();
    }
  });

  socket.on("error", (err) => {
    console.error("Socket error", err.message);
  });
});

server.listen(PORT, () => {
  console.log(`[Server] Listening on port ${PORT}`);
});
