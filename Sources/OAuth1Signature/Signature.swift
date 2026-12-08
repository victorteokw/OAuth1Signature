//
//  Signature.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/6.
//

public func signature(
    algorithm: Algorithm,
    method: String,
    url: String,
    queryParams: [String: String],
    consumerKey: String,
    consumerSecret: String?,
    accessToken: String?,
    tokenSecret: String?,
    privateKey: String?,
    callbackURL: String?,
    timestamp: String?,
    version: String?,
    realm: String?,
    nonce: String?,
    verifier: String?,
    addEmptyParametersToSignature: Bool,
) -> String {
    let queries = queryParameters(
        algorithm: algorithm,
        method: method,
        url: url,
        queryParams: queryParams,
        consumerKey: consumerKey,
        consumerSecret: consumerSecret,
        accessToken: accessToken,
        tokenSecret: tokenSecret,
        privateKey: privateKey,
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
    let signingKey = [consumerSecret ?? "", tokenSecret ?? ""]
        .map { $0.rfc3986Encoded }
        .joined(separator: "&")
    let binarySignature = // HMAC
    return binarySignature.base64EncodedString()
}
