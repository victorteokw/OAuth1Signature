//
//  RSA.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import Foundation
import Security

func rsa(message: String, privateKey: String, algorithm: Algorithm) throws -> String {
    let rsaPrivateKey = try rsaPrivateKeyFromString(pem: privateKey)
    let secKeyAlgorithm = switch algorithm {
    case .hmacSha1:
        fallthrough
    case .hmacSha256:
        fallthrough
    case .plainText:
        fallthrough
    case .hmacSha512:
        throw OAuth1SignatureError.missingConsumerSecret
    case .rsaSha1:
        SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA1
    case .rsaSha256:
        SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
    case .rsaSha512:
        SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA512
    }
    guard SecKeyIsAlgorithmSupported(rsaPrivateKey, .sign, secKeyAlgorithm) else {
        throw OAuth1SignatureError.algorithmNotSupported
    }
    var error: Unmanaged<CFError>?
    let messageData = Data(message.utf8)
    guard let signature = SecKeyCreateSignature(
        rsaPrivateKey,
        secKeyAlgorithm,
        messageData as CFData,
        &error
    ) else {
        let _ = error!.takeRetainedValue() as Error
        throw OAuth1SignatureError.invalidPrivateKey
    }
    return (signature as Data).base64EncodedString()
}

func rsaPrivateKeyFromString(pem: String) throws -> SecKey {
    let keyString = pem
            .replacingOccurrences(of: "-----BEGIN PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "-----END PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "-----BEGIN RSA PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "-----END RSA PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "\\s", with: "",
                                  options: .regularExpression)
    guard let keyData = Data(base64Encoded: keyString) else {
        throw OAuth1SignatureError.invalidPrivateKey
    }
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
