//
//  HMAC.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import CryptoKit
import Foundation

func hmac(message: String, secretKey: String, algorithm: Algorithm) throws -> String {
    let keyData = Data(secretKey.utf8)
    let messageData = Data(message.utf8)
    let key = SymmetricKey(data: keyData)
    switch algorithm {
    case .hmacSha1:
        return Data(HMAC<Insecure.SHA1>.authenticationCode(for: messageData, using: key)).base64EncodedString()
    case .hmacSha256:
        return Data(HMAC<SHA256>.authenticationCode(for: messageData, using: key)).base64EncodedString()
    case .hmacSha512:
        return Data(HMAC<SHA512>.authenticationCode(for: messageData, using: key)).base64EncodedString()
    default:
        throw OAuth1SignatureError.missingPrivateKey
    }
}
