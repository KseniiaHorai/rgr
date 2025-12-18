const Encryption = require("./encryption ");

class Server {
    constructor(name) {
        this.name = name;
        this.keyPair = null;
        this.clientRandom = null;
        this.serverRandom = null;
        this.premasterSecret = null;
        this.sessionKey = null;
    }

    generateResponse(clientHello) {
        console.log(`\nMy server receives "привіт" from my client.`);

        this.serverRandom = Encryption.generateRandom(32);
        this.clientRandom = clientHello;
        this.keyPair = Encryption.generateKeyPair();

        console.log(`32 random bytes: ${this.serverRandom}.`);
        console.log(`A pair of rsa keys has been created.`);
        console.log(`  - Public Key: ${this.keyPair.publicKey}.\n`);

        return {
            serverRandom: this.serverRandom,
            publicKey: this.keyPair.publicKey,
        };
    }

    receiveEncryptedPremaster(encryptedPremaster) {
        console.log(
            `Encrypted premaster secret received: ${encryptedPremaster}.`
        );

        this.premasterSecret = Encryption.decryptWithPrivateKey(
            encryptedPremaster,
            this.keyPair.privateKey
        );

        console.log(`Premaster secret decrypted ${this.premasterSecret}.`);

        this.sessionKey = Encryption.createKeyForSession(
            this.clientRandom,
            this.serverRandom,
            this.premasterSecret
        );

        console.log(`Session Key and IV generated (AES-256-CBC).\n`);
    }

    complete() {
        const finishedMessage = "SERVER_FINISHED";
        const encrypted = Encryption.symmetricEncrypt(
            finishedMessage,
            this.sessionKey
        );
        console.log(`Encrypted message sent - complete:  ${encrypted}.`);
        return encrypted;
    }

    receiveSecureData(encryptedData) {
        console.log(` Encrypted data received: ${encryptedData}.`);
        const decrypted = Encryption.symmetricDecrypt(
            encryptedData,
            this.sessionKey
        );
        console.log(` Decrypted data: "${decrypted}."`);
        return decrypted;
    }

    sendSecureData(data) {
        console.log(`Sending data:"${data}."`);
        const encrypted = Encryption.symmetricEncrypt(data, this.sessionKey);
        console.log(`Encrypted data: ${encrypted}.`);
        return encrypted;
    }
}

module.exports = Server;
