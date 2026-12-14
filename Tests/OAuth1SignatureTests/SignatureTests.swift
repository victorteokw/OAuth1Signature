import Testing
import Foundation
@testable import OAuth1Signature

@Test func calculatesSignatureWithPlainText() async throws {
    let signature = try signature(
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
        includesBodyHash: .no)
    #expect("consumer_secret&token_secret" == signature)
}

@Test func calculatesSignatureWithHMACSha1() async throws {
    let signature = try signature(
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
    #expect("Gev+avoeC6khqDnEHG8ng3eJ/Nk=" == signature)
}

@Test func calculatesSignatureWithRSASha1() async throws {
    let signature = try signature(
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
        includesBodyHash: .no)
    #expect(rsaSignature == signature)
}

@Test func calculatesSignatureWithHMACSha256AndIncludesEmptyCallbackURL() async throws {
    let signature = try signature(
        algorithm: .hmacSha256(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: nil,
        timestamp: "timestamp",
        version: "1.0",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: true,
        includesBodyHash: .no)
    #expect("kO1zHzskhUFP1QTsNMVHz2RI6skctJV0ADC3C1/bAto=" == signature)
}

@Test func calculatesSignatureWithHMACSha256WithoutTokenDataAndDoNotIncludeEmptyCallbackURL() async throws {
    let signature = try signature(
        algorithm: .hmacSha256(consumerSecret: "consumer_secret", tokenSecret: nil),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: nil,
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false,
        includesBodyHash: .no)
    #expect("oIjyt4sMo9HIhvmg8hFW0Tmnc/NtbklzR7sWJ5Csh8M=" == signature)
}

@Test func calculatesSignatureWithHMACSha256WithoutTokenDataAndIncludesEmptyCallbackURL() async throws {
    let signature = try signature(
        algorithm: .hmacSha256(consumerSecret: "consumer_secret", tokenSecret: nil),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: nil,
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: true,
        includesBodyHash: .no)
    #expect("egjIVCyiu3Ek5DB3GHbdIB/tz8CkZL/266Oo4JbvJAA=" == signature)
}

@Test func calculatesSignatureWithHMACSha1WithBodyHashIncluded() async throws {
    let signature = try signature(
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
        includesBodyHash: .yes(bodyHash: bodyHash(algorithm: .sha1, data: Data("{}".utf8))))
    #expect("9mrqj/63ERBhBIL5/SwVjFLjLsU=" == signature)
}

@Test func calculatesSignatureWithSpecialCharacters() async throws {
    let signature = try signature(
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
        includesBodyHash: .yes(bodyHash: bodyHash(algorithm: .sha1, data: Data("{}".utf8))))
    #expect("wHwlGLIVcEYRasmEaqmllUCcFBc=" == signature)
}
