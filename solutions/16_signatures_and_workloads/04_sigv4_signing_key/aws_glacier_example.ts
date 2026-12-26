// Example values copied from the Amazon Glacier Developer Guide, "Signing
// Requests", section "Example Signature Calculation" (Create Vault, 25 May
// 2012, us-east-1). Source:
// https://github.com/awsdocs/amazon-glacier-developer-guide/blob/master/doc_source/amazon-glacier-signing-requests.md
// Copyright 2017 Amazon.com, Inc. or its affiliates. The documentation is
// made available under CC BY-SA 4.0 (the repository's LICENSE-SUMMARY).
// Only the example values are reproduced. The secret access key is the
// documentation's demonstration key and opens nothing.

export const secretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
export const accessKeyId = "AKIAIOSFODNN7EXAMPLE";

export const amzDate = "20120525T002453Z";
export const region = "us-east-1";
export const service = "glacier";

export const canonicalRequest = `PUT
/-/vaults/examplevault

host:glacier.us-east-1.amazonaws.com
x-amz-date:20120525T002453Z
x-amz-glacier-version:2012-06-01

host;x-amz-date;x-amz-glacier-version
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`;

export const canonicalRequestHash = "5f1da1a2d0feb614dd03d71e87928b8e449ac87614479332aced3a701f916743";

export const stringToSign = `AWS4-HMAC-SHA256
20120525T002453Z
20120525/us-east-1/glacier/aws4_request
5f1da1a2d0feb614dd03d71e87928b8e449ac87614479332aced3a701f916743`;

export const signature = "3ce5b2f2fffac9262b4da9256f8d086b4aaf42eba5f111c21681a65a127b7c2a";
