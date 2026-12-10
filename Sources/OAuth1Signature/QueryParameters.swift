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
    accessToken: String?,
    callbackURL: String?,
    timestamp: String?,
    version: String?,
    nonce: String?,
    verifier: String?,
    addEmptyParametersToSignature: Bool,
    includesBodyHash: IncludesBodyHash,
) throws -> [String: String] {
    try queryParameters(
        algorithm: algorithm,
        method: method,
        url: url,
        queryParams: queryParams,
        consumerKey: consumerKey,
        accessToken: accessToken,
        callbackURL: callbackURL,
        timestamp: timestamp,
        version: version,
        nonce: nonce,
        verifier: verifier,
        addEmptyParametersToSignature: addEmptyParametersToSignature,
        includesBodyHash: includesBodyHash,
        includesSignature: true)
}

func queryParameters(
    algorithm: Algorithm,
    method: String,
    url: String,
    queryParams: [String: String],
    consumerKey: String,
    accessToken: String?,
    callbackURL: String?,
    timestamp: String?,
    version: String?,
    nonce: String?,
    verifier: String?,
    addEmptyParametersToSignature: Bool,
    includesBodyHash: IncludesBodyHash,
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
    ]
    for (key, value) in url.uniqueQueryParameters(includesEmpty: addEmptyParametersToSignature) {
        dictionary[key] = value
    }
    for (key, value) in queryParams {
        dictionary[key] = value
    }
    if case let .yes(data) = includesBodyHash {
        dictionary["oauth_body_hash"] = switch algorithm {
        case .hmacSha1(_, _):
            hmac(message: data, secretKey: algorithm.hmacSigningKey, algorithm: .sha1)
        case .hmacSha256(_, _):
            hmac(message: data, secretKey: algorithm.hmacSigningKey, algorithm: .sha256)
        case .hmacSha512(_, _):
            hmac(message: data, secretKey: algorithm.hmacSigningKey, algorithm: .sha512)
        case .rsaSha1(let privateKey):
            hmac(message: data, secretKey: privateKey, algorithm: .sha1)
        case .rsaSha256(let privateKey):
            hmac(message: data, secretKey: privateKey, algorithm: .sha256)
        case .rsaSha512(let privateKey):
            hmac(message: data, secretKey: privateKey, algorithm: .sha512)
        case .plainText(_, _):
            ""
        }
    }
    if includesSignature {
        dictionary["oauth_signature"] = try signature(
            algorithm: algorithm,
            method: method,
            url: url,
            queryParams: queryParams,
            consumerKey: consumerKey,
            accessToken: accessToken,
            callbackURL: callbackURL,
            timestamp: timestamp,
            version: version,
            nonce: nonce,
            verifier: verifier,
            addEmptyParametersToSignature: addEmptyParametersToSignature,
            includesBodyHash: includesBodyHash)
    }
    if !addEmptyParametersToSignature {
        dictionary = dictionary.filter { !$0.value.isEmpty }
    }
    return dictionary
}
