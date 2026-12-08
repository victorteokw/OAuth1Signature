//
//  AuthorizationHeaderTests.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import Testing
@testable import OAuth1Signature

//@Test func calculatesAuthorizationHeaderWithHMACSha1() async throws {
//    let header = try authorizationHeader(
//        algorithm: .hmacSha1(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
//        method: "GET",
//        url: "https://www.baidu.com",
//        queryParams: [:],
//        consumerKey: "consumer_key",
//        accessToken: "access_token",
//        callbackURL: "callback_url",
//        timestamp: "timestamp",
//        version: "1.0",
//        realm: "realm",
//        nonce: "nonce",
//        verifier: "verifier",
//        addEmptyParametersToSignature: false)
//    print("see signature \(header)")
//    #expect("Gev+avoeC6khqDnEHG8ng3eJ/Nk=" == header)
//    // Gev%2BavoeC6khqDnEHG8ng3eJ%2FNk%3D
//}
