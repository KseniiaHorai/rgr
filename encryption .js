const crypto = require("crypto");

class Encryption {
    static createKeyForSession(clientRandom, serverRandom, premasterSecret) {
        const secret = Buffer.from(premasterSecret, "hex");
        const seed = Buffer.concat([
            Buffer.from(clientRandom, "hex"),
            Buffer.from(serverRandom, "hex"),
        ]);

        const prf = (key, seed, length) => {
            return crypto
                .pbkdf2Sync(key, seed, 10000, length, "sha256")
                .toString("hex");
        };

        const keyLength = 32;
        const ivLength = 16;

        const masterSecret = prf(
            secret,
            Buffer.from("master secret" + seed.toString("hex")),
            48
        );
        const sessionKey = prf(
            Buffer.from(masterSecret, "hex"),
            Buffer.from("key expansion" + seed.toString("hex")),
            keyLength + ivLength
        );

        return {
            key: sessionKey.substring(0, keyLength * 2),
            iv: sessionKey.substring(keyLength * 2, (keyLength + ivLength) * 2),
        };
    }

    static generateRandom(length = 32) {
        return crypto.randomBytes(length).toString("hex");
    }

    static encryptWithPublicKey(data, publicKey) {
        const buffer = Buffer.from(data, "utf8");
        const encrypted = crypto.publicEncrypt(
            {
                key: publicKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: "sha256",
            },
            buffer
        );
        return encrypted.toString("base64");
    }

    static decryptWithPrivateKey(encryptedData, privateKey) {
        const buffer = Buffer.from(encryptedData, "base64");
        const decrypted = crypto.privateDecrypt(
            {
                key: privateKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: "sha256",
            },
            buffer
        );
        return decrypted.toString("utf8");
    }

    static generateKeyPair() {
        const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
            modulusLength: 2048,
            publicKeyEncoding: {
                type: "spki",
                format: "pem",
            },
            privateKeyEncoding: {
                type: "pkcs8",
                format: "pem",
            },
        });
        return { publicKey, privateKey };
    }

    static symmetricEncrypt(data, sessionKey) {
        const key = Buffer.from(sessionKey.key, "hex");
        const iv = Buffer.from(sessionKey.iv, "hex");
        const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
        let encrypted = cipher.update(data, "utf8", "base64");
        encrypted += cipher.final("base64");
        return encrypted;
    }

    static symmetricDecrypt(encryptedData, sessionKey) {
        const key = Buffer.from(sessionKey.key, "hex");
        const iv = Buffer.from(sessionKey.iv, "hex");
        try {
            const decipher = crypto.createDecipheriv("aes-256-cbc", key, iv);
            let decrypted = decipher.update(encryptedData, "base64", "utf8");
            decrypted += decipher.final("utf8");
            return decrypted;
        } catch (error) {
            return "Decrypting error";
        }
    }
}

module.exports = Encryption;
