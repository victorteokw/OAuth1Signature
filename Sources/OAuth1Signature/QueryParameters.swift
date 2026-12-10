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
    withoutURLEncoding: Bool = false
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
        includesSignature: true,
        withoutURLEncoding: withoutURLEncoding)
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
    withoutURLEncoding: Bool,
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
    if !withoutURLEncoding {
        dictionary = dictionary.mapValues { $0.rfc3986Encoded }
    }
    for (key, value) in url.uniqueQueryParameters(includesEmpty: addEmptyParametersToSignature) {
        dictionary[key] = withoutURLEncoding ? value : value.rfc3986Encoded
    }
    for (key, value) in queryParams {
        dictionary[key] = withoutURLEncoding ? value : value.rfc3986Encoded
    }
    if case let .yes(data) = includesBodyHash {
        let bodyHash = switch algorithm {
        case .hmacSha1:
            bodyHash(algorithm: .sha1, data: data)
        case .hmacSha256:
            bodyHash(algorithm: .sha256, data: data)
        case .hmacSha512:
            bodyHash(algorithm: .sha512, data: data)
        case .rsaSha1:
            bodyHash(algorithm: .sha1, data: data)
        case .rsaSha256:
            bodyHash(algorithm: .sha256, data: data)
        case .rsaSha512:
            bodyHash(algorithm: .sha512, data: data)
        case .plainText(_, _):
            ""
        }
        dictionary["oauth_body_hash"] = withoutURLEncoding ? bodyHash : bodyHash.rfc3986Encoded
    }
    if includesSignature {
        let signature = try signature(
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
        dictionary["oauth_signature"] = signature
    }
    if !addEmptyParametersToSignature {
        dictionary = dictionary.filter { !$0.value.isEmpty }
    }
    return dictionary
}
