//
//  HMAC.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import CryptoKit
import Foundation

func hmac(message: String, secretKey: String, algorithm: SHA) -> String {
    let messageData = Data(message.utf8)
    return hmac(message: messageData, secretKey: secretKey, algorithm: algorithm)
}

func hmac(message: Data, secretKey: String, algorithm: SHA) -> String {
    let keyData = Data(secretKey.utf8)
    let key = SymmetricKey(data: keyData)
    switch algorithm {
    case .sha1:
        return Data(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key)).signatureEncodedString
    case .sha256:
        return Data(HMAC<SHA256>.authenticationCode(for: message, using: key)).signatureEncodedString
    case .sha512:
        return Data(HMAC<SHA512>.authenticationCode(for: message, using: key)).signatureEncodedString
    }
}
