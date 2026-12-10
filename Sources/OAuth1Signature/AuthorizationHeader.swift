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
    queryParams: [String: String],
    consumerKey: String,
    accessToken: String?,
    callbackURL: String?,
    timestamp: String?,
    version: String?,
    realm: String?,
    nonce: String?,
    verifier: String?,
    addEmptyParametersToSignature: Bool,
    includesBodyHash: IncludesBodyHash,
) throws -> String {
    let queries = try queryParameters(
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
    var realmString = ""
    if let realm, !realm.isEmpty {
        realmString = "realm=\"\(realm)\","
    }
    return "OAuth \(realmString)" + queries
        .sorted { $0.0 < $1.0 }
        .map { $0.0 + "=\"" + $0.1 + "\"" }
        .joined(separator: ",")
}
