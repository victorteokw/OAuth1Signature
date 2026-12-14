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
        addEmptyParametersToSignature: false,
        includesBodyHash: .no)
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

@Test func calculatesQueryParamsWithPlainText() async throws {
    let queryParams = try queryParameters(
        algorithm: .plainText(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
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
        addEmptyParametersToSignature: false,
        includesBodyHash: .no,
        withoutURLEncoding: true)
    #expect([
        "oauth_version": "1.0",
        "oauth_nonce": "nonce",
        "oauth_consumer_key": "consumer_key",
        "oauth_signature": "consumer_secret&token_secret",
        "oauth_callback": "callback_url",
        "oauth_signature_method": "PLAINTEXT",
        "oauth_timestamp": "timestamp",
        "oauth_token": "access_token",
        "oauth_verifier": "verifier"
    ] == queryParams)
}

@Test func calculatesQueryParamsWithRSASha1() async throws {
    let queryParams = try queryParameters(
        algorithm: .rsaSha1(privateKey: rsaKey),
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
        addEmptyParametersToSignature: false,
        includesBodyHash: .no,
        withoutURLEncoding: true)
    #expect([
        "oauth_version": "1.0",
        "oauth_nonce": "nonce",
        "oauth_consumer_key": "consumer_key",
        "oauth_signature": rsaSignature,
        "oauth_callback": "callback_url",
        "oauth_signature_method": "RSA-SHA1",
        "oauth_timestamp": "timestamp",
        "oauth_token": "access_token",
        "oauth_verifier": "verifier"
    ] == queryParams)
}

@Test func calculatesQueryParamsWithSpecialCharacters() async throws {
    let queryParams = try queryParameters(
        algorithm: .hmacSha1(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: "https://www.example.com",
        timestamp: "timestamp",
        version: "1.0",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false,
        includesBodyHash: .no)
    #expect([
        "oauth_version": "1.0",
        "oauth_nonce": "nonce",
        "oauth_consumer_key": "consumer_key",
        "oauth_signature": "57zerEuHswMAYzDPHSrx29jO%2BMw%3D",
        "oauth_callback": "https%3A%2F%2Fwww.example.com",
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": "timestamp",
        "oauth_token": "access_token",
        "oauth_verifier": "verifier"
    ] == queryParams)
}
