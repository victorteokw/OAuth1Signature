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
) throws -> [String: String] {
    try queryParameters(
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
        includesSignature: true)
}

func queryParameters(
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
    includesSignature: Bool,
) throws -> [String: String] {
    var dictionary = [
        "oauth_callback": callbackURL ?? "",
        "oauth_consumer_key": consumerKey,
        "oauth_nonce": nonce ?? UUID().uuidString,
        "oauth_signature_method": algorithm.queryValue,
        "oauth_timestamp": timestamp ?? String(Int(Date().timeIntervalSince1970)),
        "oauth_token": accessToken ?? "",
        "oauth_verifier": verifier ?? "",
        "oauth_version": version ?? "1.0",
        "realm": realm ?? "",
    ]
    for (key, value) in url.uniqueQueryParameters(includesEmpty: addEmptyParametersToSignature) {
        dictionary[key] = value
    }
    for (key, value) in queryParams {
        dictionary[key] = value
    }
    if includesSignature {
        dictionary["oauth_signature"] = try signature(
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
    }
    if !addEmptyParametersToSignature {
        dictionary = dictionary.filter { !$0.value.isEmpty }
    }
    return dictionary
}
