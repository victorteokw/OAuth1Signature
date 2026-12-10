//
//  RSA.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import Foundation
import Security

func rsa(message: String, privateKey: String, algorithm: SHA) throws -> String {
    let messageData = Data(message.utf8)
    return try rsa(message: messageData, privateKey: privateKey, algorithm: algorithm)
}

func rsa(message: Data, privateKey: String, algorithm: SHA) throws -> String {
    let rsaPrivateKey = try rsaPrivateKeyFromString(pem: privateKey)
    let secKeyAlgorithm = switch algorithm {
    case .sha1:
        SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA1
    case .sha256:
        SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
    case .sha512:
        SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA512
    }
    guard SecKeyIsAlgorithmSupported(rsaPrivateKey, .sign, secKeyAlgorithm) else {
        throw OAuth1SignatureError.algorithmNotSupported
    }
    var error: Unmanaged<CFError>?

    guard let signature = SecKeyCreateSignature(
        rsaPrivateKey,
        secKeyAlgorithm,
        message as CFData,
        &error
    ) else {
        let _ = error!.takeRetainedValue() as Error
        throw OAuth1SignatureError.invalidPrivateKey
    }
    return (signature as Data).signatureEncodedString
}

func rsaPrivateKeyFromString(pem: String) throws -> SecKey {
    let keyString = pem
            .replacingOccurrences(of: "-----BEGIN PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "-----END PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "-----BEGIN RSA PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "-----END RSA PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "\\s", with: "",
                                  options: .regularExpression)
    guard let pemData = Data(base64Encoded: keyString) else {
        throw OAuth1SignatureError.invalidPrivateKey
    }
    let keyData = try stripKeyHeader(keyData: pemData)
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
        kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(
        keyData as CFData,
        attributes as CFDictionary,
        &error
    ) else {
        let _ = error!.takeRetainedValue() as Error
        throw OAuth1SignatureError.invalidPrivateKey
    }
    return key
}
