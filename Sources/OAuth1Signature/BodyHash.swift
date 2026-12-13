//
//  BodyHash.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/10.
//

import CryptoKit
import Foundation

func bodyHash(algorithm: SHA, data: [any DataProtocol]) -> String {
    switch algorithm {
    case .sha1:
        var hash = Insecure.SHA1()
        data.forEach { hash.update(data: $0) }
        return Data(hash.finalize()).base64EncodedString()
    case .sha256:
        var hash = SHA256()
        data.forEach { hash.update(data: $0) }
        return Data(hash.finalize()).base64EncodedString()
    case .sha512:
        var hash = SHA512()
        data.forEach { hash.update(data: $0) }
        return Data(hash.finalize()).base64EncodedString()
    }
}
