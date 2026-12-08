//
//  QueryParameters.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

import Foundation

public func queryParameters(
    algorithm: Algorithm,
    method: String,
    url: String,
    queryParams: [(String, String)],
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
) -> [(String, String)] {
    queryParametersWithEmptyValues(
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
        addEmptyParametersToSignature: addEmptyParametersToSignature)
            .filter { !$0.1.isEmpty }
}

fileprivate func queryParametersWithEmptyValues(
    algorithm: Algorithm,
    method: String,
    url: String,
    queryParams: [(String, String)],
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
) -> [(String, String)] {
    [
        ("oauth_callback", callbackURL ?? ""),
        ("oauth_consumer_key", consumerKey),
        ("oauth_nonce", nonce ?? UUID().uuidString),
        ("oauth_signature", signature(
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
            addEmptyParametersToSignature: addEmptyParametersToSignature)),
        ("oauth_signature_method", algorithm.queryValue),
        ("oauth_timestamp", timestamp ?? String(Int(Date().timeIntervalSince1970))),
        ("oauth_token", accessToken ?? ""),
        ("oauth_verifier", verifier ?? ""),
        ("oauth_version", version ?? "1.0"),
        ("realm", realm ?? ""),
    ]
}
