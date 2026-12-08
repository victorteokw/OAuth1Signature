//
//  Algorithm.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

public enum Algorithm {
    case hmacSha1(consumerSecret: String, tokenSecret: String?)
    case hmacSha256(consumerSecret: String, tokenSecret: String?)
    case hmacSha512(consumerSecret: String, tokenSecret: String?)
    case rsaSha1(privateKey: String)
    case rsaSha256(privateKey: String)
    case rsaSha512(privateKey: String)
    case plainText(consumerSecret: String, tokenSecret: String?)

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

    var consumerSecret: String {
        switch self {
        case .hmacSha1(consumerSecret: let consumerSecret, tokenSecret: _): consumerSecret
        case .hmacSha256(consumerSecret: let consumerSecret, tokenSecret: _): consumerSecret
        case .hmacSha512(consumerSecret: let consumerSecret, tokenSecret: _): consumerSecret
        default: ""
        }
    }

    var tokenSecret: String {
        switch self {
        case .hmacSha1(consumerSecret: _, tokenSecret: let tokenSecret): tokenSecret ?? ""
        case .hmacSha256(consumerSecret: _, tokenSecret: let tokenSecret): tokenSecret ?? ""
        case .hmacSha512(consumerSecret: _, tokenSecret: let tokenSecret): tokenSecret ?? ""
        default: ""
        }
    }

    var hmacSigningKey: String {
        [consumerSecret, tokenSecret]
            .map { $0.rfc3986Encoded }
            .joined(separator: "&")
    }
}
