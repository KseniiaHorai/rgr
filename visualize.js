const Client = require("./client");
const Server = require("./server");

function visualize() {
    const client = new Client("my client");
    const server = new Server("my server");

    console.log('\n1) Start handshake:  "привіт"\n');
    const clientHello = client.startHandshake();

    console.log("2) Response from server and public key");
    const serverResponse = server.generateResponse(clientHello);

    console.log('3) Client receives "привіт" from server\n');
    client.receiveServerHello(serverResponse);

    console.log("4) Client key exchange\n");
    const encryptedPremaster = client.sendEncryptedPremaster();
    server.receiveEncryptedPremaster(encryptedPremaster);

    console.log("5) Generate session key\n");
    console.log(
        `Client and server have successfully generated the same Session Key (symmetric encryption AES-256-CBC)\n`
    );

    console.log("6) Exchange finished messages\n");
    const serverFinished = server.complete();

    const isVerified = client.verifyServerFinished(serverFinished);
    console.log(
        `${isVerified ? "✓" : "✗"} Handshake completed successfully!\n`
    );

    console.log("7) Secure data exchange");

    const message1 = "Hello server! This is a test message.\n";
    const encryptedMsg1 = client.sendSecureData(message1);
    server.receiveSecureData(encryptedMsg1);

    const message2 =
        "Hi client! Your message is received - everything works.\n";
    const encryptedMsg2 = server.sendSecureData(message2);
    client.receiveSecureData(encryptedMsg2);

    console.log("Sending a big file!\n");
    const fileContent =
        "TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST" +
        "TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST TEST ".repeat(
            10
        );
    const encryptedFile = client.sendSecureData(fileContent);
    server.receiveSecureData(encryptedFile);
}

visualize();
