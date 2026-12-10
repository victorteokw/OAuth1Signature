//
//  BodyHash.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/10.
//

import CryptoKit
import Foundation

func bodyHash(algorithm: SHA, data: Data) -> String {
    switch algorithm {
    case .sha1:
        var hash = Insecure.SHA1()
        hash.update(data: data)
        return Data(hash.finalize()).base64EncodedString()
    case .sha256:
        var hash = SHA256()
        hash.update(data: data)
        return Data(hash.finalize()).base64EncodedString()
    case .sha512:
        var hash = SHA512()
        hash.update(data: data)
        return Data(hash.finalize()).base64EncodedString()
    }
}
