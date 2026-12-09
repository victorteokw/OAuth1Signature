import Testing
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
        addEmptyParametersToSignature: false)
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
        addEmptyParametersToSignature: false)
    #expect("Gev%2BavoeC6khqDnEHG8ng3eJ%2FNk%3D" == signature)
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
        addEmptyParametersToSignature: false)
    #expect("""
F8AZkslPkcJ2Tx065M596LicUCc7jAehlfog4rcYpJgUSR3uL0DEk%2BziX4Rm8e7ErDOf1m6rY9miOosv2Rkwu8SOIfHxXIFTI7i6o%2BnWb4MNom0XTJMOtSzC9hmysPnpBKqvrMHQf74C7JdmAa%2BIj2k24PAap%2BoBbpB9X0FVwv0HimtlKf9I0R1qCK%2FChke2%2BeEVadH3dXXCHTTluDt2KVxMr8KAnF7hEOd6vSAx1SRgWam94oK%2F3qhHWPMhoP9%2BMZr7Eg0adolzC0fwjq1paJbIwXBtF%2FJqYR7bQuDgo2Cc%2BdNnydACVqlFalcSYpmh7YJYEny5UI47eusuI8w44g%3D%3D
""" == signature)
}
