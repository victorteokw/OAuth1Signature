//
//  AuthorizationHeader.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

public func authorizationHeader(
    algorithm: Algorithm,
    method: String,
    url: String,
    consumerKey: String,
    consumerSecret: String?,
    accessToken: String?,
    tokenSecret: String?,
    privateKey: String?,
    timestamp: String?,
    version: String?,
    realm: String?,
    nonce: String?,
    verifier: String?,
    addEmptyParametersToSignature: Bool,
) -> String {
    return ""
}
