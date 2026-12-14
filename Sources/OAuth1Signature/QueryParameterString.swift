//
//  QueryParameterString.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/10.
//

import Foundation

public func queryParameterString(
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
) throws -> String {
    let queryParams = try queryParameters(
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
        withoutURLEncoding: false)
    return queryParams
        .sorted { $0.key < $1.key }
        .map { "\($0.key)=\($0.value)" }
        .joined(separator: "&")
}
