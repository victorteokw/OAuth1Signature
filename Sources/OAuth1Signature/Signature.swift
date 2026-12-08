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

    url.uniqueQueryParameters(includesEmpty: addEmptyParametersToSignature)
    let sign: String = url.uniqueQueryParameters(includesEmpty: addEmptyParametersToSignature)
    let signatureUnsigned = ([method, url.queryAndHashStripped, sign] as [any StringProtocol])
        .map { $0.rfc3986Encoded }
        .joined(separator: "&")
    let signingKey = [consumerSecret ?? "", tokenSecret ?? ""]
        .map { $0.rfc3986Encoded }
        .joined(separator: "&")

    return ""
}
