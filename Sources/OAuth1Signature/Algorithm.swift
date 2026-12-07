//
//  Algorithm.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

public enum Algorithm {
    case hmacSha1
    case hmacSha256
    case hmacSha512
    case rsaSha1
    case rsaSha256
    case rsaSha512
    case plainText

    var queryValue: String {
        switch self {
        case .hmacSha1:
            "HMAC-SHA1"
        case .hmacSha256:
            "HMAC-SHA256"
        case .hmacSha512:
            "HMAC-SHA512"
        case .rsaSha1:
            "RSA-SHA1"
        case .rsaSha256:
            "RSA-SHA256"
        case .rsaSha512:
            "RSA-SHA512"
        case .plainText:
            "PLAINTEXT"
        }
    }
}
