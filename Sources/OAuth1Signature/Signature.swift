//
//  Signature.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/6.
//

import Foundation

func signature(
    algorithm: Algorithm,
    method: String,
    url: String,
    queryParams: [String: String],
    consumerKey: String,
    accessToken: String?,
    callbackURL: String?,
    timestamp: String?,
    version: String?,
    realm: String?,
    nonce: String?,
    verifier: String?,
    addEmptyParametersToSignature: Bool,
) throws -> String {
    switch algorithm {
    case .plainText(let consumerSecret, let tokenSecret):
        plainTextSignature(consumerSecret: consumerSecret, tokenSecret: tokenSecret)
    default:
        try encryptedSignature(
            algorithm: algorithm,
            method: method,
            url: url,
            queryParams: queryParams,
            consumerKey: consumerKey,
            accessToken: accessToken,
            callbackURL: callbackURL,
            timestamp: timestamp,
            version: version,
            realm: realm,
            nonce: nonce,
            verifier: verifier,
            addEmptyParametersToSignature: addEmptyParametersToSignature)
    }
}

func plainTextSignature(consumerSecret: String?, tokenSecret: String?) -> String {
    "\(consumerSecret ?? "")&\(tokenSecret ?? "")"
}

func encryptedSignature(
    algorithm: Algorithm,
    method: String,
    url: String,
    queryParams: [String: String],
    consumerKey: String,
    accessToken: String?,
    callbackURL: String?,
    timestamp: String?,
    version: String?,
    realm: String?,
    nonce: String?,
    verifier: String?,
    addEmptyParametersToSignature: Bool,
) throws -> String {
    let queries = try queryParameters(
        algorithm: algorithm,
        method: method,
        url: url,
        queryParams: queryParams,
        consumerKey: consumerKey,
        accessToken: accessToken,
        callbackURL: callbackURL,
        timestamp: timestamp,
        version: version,
        realm: realm,
        nonce: nonce,
        verifier: verifier,
        addEmptyParametersToSignature: addEmptyParametersToSignature,
        includesSignature: false)
    let signString: String = queries
        .compactMap { ($0.key, $0.value) }
        .sorted { $0.0 < $1.0 }
        .map { $0.0 + "=" + $0.1 }
        .joined(separator: "&")
    let signatureUnsigned = ([method, url.queryAndHashStripped, signString] as [any StringProtocol])
        .map { $0.rfc3986Encoded }
        .joined(separator: "&")
    switch algorithm {
    case .hmacSha1:
        return hmac(message: signatureUnsigned, secretKey: algorithm.hmacSigningKey, algorithm: .sha1)
    case .hmacSha256:
        return hmac(message: signatureUnsigned, secretKey: algorithm.hmacSigningKey, algorithm: .sha256)
    case .hmacSha512:
        return hmac(message: signatureUnsigned, secretKey: algorithm.hmacSigningKey, algorithm: .sha512)
    case .rsaSha1(let privateKey):
        return try rsa(message: signatureUnsigned, privateKey: privateKey, algorithm: .sha1)
    case .rsaSha256(let privateKey):
        return try rsa(message: signatureUnsigned, privateKey: privateKey, algorithm: .sha256)
    case .rsaSha512(let privateKey):
        return try rsa(message: signatureUnsigned, privateKey: privateKey, algorithm: .sha512)
    default:
        fatalError("unreachable")
    }
}
