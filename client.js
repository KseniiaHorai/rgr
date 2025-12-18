const Encryption = require("./encryption ");

class Client {
    constructor(name) {
        this.name = name;
        this.clientRandom = null;
        this.serverRandom = null;
        this.serverPublicKey = null;
        this.premasterSecret = null;
        this.sessionKey = null;
    }

    startHandshake() {
        this.clientRandom = Encryption.generateRandom(32);
        console.log(`My client is creating a handshake.`);
        console.log(`32 random bytes: ${this.clientRandom}.`);
        console.log(`"привіт" from client is sent.\n`);
        return this.clientRandom;
    }

    receiveServerHello(serverResponse) {
        console.log(`"привіт" from server is received`);
        this.serverRandom = serverResponse.serverRandom;
        this.serverPublicKey = serverResponse.publicKey;

        console.log(`Server random - 32 bytes: ${this.serverRandom}.`);
        console.log(`Server public key (RSA 2048): ${this.serverPublicKey}.`);
        console.log(`Server public key is received\n`);
    }

    sendEncryptedPremaster() {
        this.premasterSecret = Encryption.generateRandom(48);
        console.log(
            `Premaster Secret (48 bytes) was generated: ${this.premasterSecret}.`
        );

        const encrypted = Encryption.encryptWithPublicKey(
            this.premasterSecret,
            this.serverPublicKey
        );

        console.log(`Premaster Secret encrypted with server public key (RSA)`);
        console.log(
            `Encrypted Premaster Secret sent ${encrypted.substring(0, 50)}...`
        );

        this.sessionKey = Encryption.createKeyForSession(
            this.clientRandom,
            this.serverRandom,
            this.premasterSecret
        );

        console.log(`Session Key and IV generated (AES-256-CBC)`);

        return encrypted;
    }

    verifyServerFinished(encryptedFinished) {
        const decrypted = Encryption.symmetricDecrypt(
            encryptedFinished,
            this.sessionKey
        );
        console.log(` Verifying Server Finished: ${decrypted}`);
        return decrypted === "SERVER_FINISHED";
    }

    sendSecureData(data) {
        console.log(`\nSending data: "${data}."`);
        const encrypted = Encryption.symmetricEncrypt(data, this.sessionKey);
        console.log(`Encrypted data: ${encrypted}.`);
        return encrypted;
    }

    receiveSecureData(encryptedData) {
        console.log(`Encrypted data received: ${encryptedData}.`);
        const decrypted = Encryption.symmetricDecrypt(
            encryptedData,
            this.sessionKey
        );
        console.log(`Decrypted data: "${decrypted}."`);
        return decrypted;
    }
}

module.exports = Client;
