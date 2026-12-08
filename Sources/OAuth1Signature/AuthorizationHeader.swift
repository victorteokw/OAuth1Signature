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
) throws -> String {
    "OAuth " + (try queryParameters(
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
            .sorted { $0.0 < $1.0 }
            .map { $0.0 + "=\"" + $0.1 + "\"" }
            .joined(separator: "&"))
}
