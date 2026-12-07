//
//  OAuth1Signature.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/6.
//

public func signature(
    algorithm: Algorithm,
    method: String,
    url: String,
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
    return ""
}
