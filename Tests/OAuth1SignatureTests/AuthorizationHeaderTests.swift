//
//  AuthorizationHeaderTests.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import Testing
@testable import OAuth1Signature

@Test func calculatesAuthorizationHeaderWithHMACSha1() async throws {
    let header = try authorizationHeader(
        algorithm: .hmacSha1(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        realm: "realm",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false)
    #expect("""
OAuth realm="realm",oauth_callback="callback_url",oauth_consumer_key="consumer_key",oauth_nonce="nonce",oauth_signature="Gev%2BavoeC6khqDnEHG8ng3eJ%2FNk%3D",oauth_signature_method="HMAC-SHA1",oauth_timestamp="timestamp",oauth_token="access_token",oauth_verifier="verifier",oauth_version="1.0"
""" == header)
}

@Test func calculatesAuthorizationHeaderWithPlainText() async throws {
    let header = try authorizationHeader(
        algorithm: .plainText(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        realm: "realm",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false)
    #expect("""
OAuth realm="realm",oauth_callback="callback_url",oauth_consumer_key="consumer_key",oauth_nonce="nonce",oauth_signature="consumer_secret&token_secret",oauth_signature_method="PLAINTEXT",oauth_timestamp="timestamp",oauth_token="access_token",oauth_verifier="verifier",oauth_version="1.0"
""" == header)
}

@Test func calculatesAuthorizationHeaderWithRSASha1() async throws {
    let header = try authorizationHeader(
        algorithm: .rsaSha1(privateKey: rsaKey),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        realm: "realm",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false)
    #expect("""
OAuth realm="realm",oauth_callback="callback_url",oauth_consumer_key="consumer_key",oauth_nonce="nonce",oauth_signature="F8AZkslPkcJ2Tx065M596LicUCc7jAehlfog4rcYpJgUSR3uL0DEk%2BziX4Rm8e7ErDOf1m6rY9miOosv2Rkwu8SOIfHxXIFTI7i6o%2BnWb4MNom0XTJMOtSzC9hmysPnpBKqvrMHQf74C7JdmAa%2BIj2k24PAap%2BoBbpB9X0FVwv0HimtlKf9I0R1qCK%2FChke2%2BeEVadH3dXXCHTTluDt2KVxMr8KAnF7hEOd6vSAx1SRgWam94oK%2F3qhHWPMhoP9%2BMZr7Eg0adolzC0fwjq1paJbIwXBtF%2FJqYR7bQuDgo2Cc%2BdNnydACVqlFalcSYpmh7YJYEny5UI47eusuI8w44g%3D%3D",oauth_signature_method="RSA-SHA1",oauth_timestamp="timestamp",oauth_token="access_token",oauth_verifier="verifier",oauth_version="1.0"
""" == header)
}
