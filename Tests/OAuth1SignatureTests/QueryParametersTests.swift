//
//  QueryParametersTests.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import Testing
@testable import OAuth1Signature

@Test func calculatesQueryParamsWithHMACSha1() async throws {
    let queryParams = try queryParameters(
        algorithm: .hmacSha1(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false)
    print("see signature \(queryParams)")
    #expect([
        "oauth_version": "1.0",
        "oauth_nonce": "nonce",
        "oauth_consumer_key": "consumer_key",
        "oauth_signature": "Gev%2BavoeC6khqDnEHG8ng3eJ%2FNk%3D",
        "oauth_callback": "callback_url",
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": "timestamp",
        "oauth_token": "access_token",
        "oauth_verifier": "verifier"
    ] == queryParams)
}
