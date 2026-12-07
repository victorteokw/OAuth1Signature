//
//  QueryParams.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

public func queryParams(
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
) -> [(String, String)] {
    return []
}
