<?php

namespace App\Helpers; // Adjust the namespace as needed

class SignatureGenerator
{
    private $private_key_path;
    private $certificate_path;

    public function __construct($private_key_path, $certificate_path)
    {
        $this->private_key_path = $private_key_path;
        $this->certificate_path = $certificate_path;
    }
    /**
     * Generates a signature header based on provided details.
     *
     * @param string $privateKeyPath Path to the PEM encoded private key file.
     * @param string $url The URL of the request.
     * @param string $method The HTTP method (e.g., GET, POST).
     * @param string $body The request body (optional).
     * @return string The generated signature header.
     * @throws \Exception
     */
    public function generateSignatureHeader(string $url, string $method, string $body = ""): string
    {
        // Read the private key from the file
        $privateKey = openssl_pkey_get_private(file_get_contents($this->private_key_path));
        if (!$privateKey) {
            throw new \Exception("Failed to read private key from file.");
        }

        $certificate = openssl_pkey_get_public(file_get_contents($this->certificate_path));
        if (!$certificate) {
            throw new \Exception("Failed to read certificate key from file.");
        }

        $certData = openssl_pkey_get_details($certificate);
        
        $keyId = base64_encode($certData["key"]);

        // Define required headers
        $headers = strtolower("(request-target) host date digest");

        // Build the signing string
        $signingString = "$method $url\n";
        $signingString .= trim($headers) . "\n";

        // Calculate digest if body is present
        if (!empty($body)) {
            $digest = hash('sha512', $body, true);
            $signingString .= base64_encode($digest);
        }
        dd($signingString);
        // Sign the string with the private key
        $signature = "";
        $result = openssl_private_encrypt($signingString, $signature, $privateKey);
        if (!$result) {
            throw new \Exception("Failed to sign the request data.");
        }

        // Base64 encode the signature
        $signature = base64_encode($signature);

        // Build the signature header
        $header = sprintf(
            "Signature: keyId=\"%s\", algorithm=\"rsa-sha512\", headers=\"%s\", signature=\"%s\"",
            $keyId,
            $headers,
            $signature
        );

        return $header;
    }
}