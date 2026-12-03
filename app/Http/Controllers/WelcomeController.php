<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use App\Helpers\SignatureGenerator;
use Carbon\Carbon;

class WelcomeController extends Controller
{
    public function index(Request $request)
    {
        $signature = '';
        $certs = '';
        $algo_rsa = 'rsa-sha512';
        $password = 'Da+fOkCFC+XTJCHdkkdqqg==';
        $p12File   = "C:\\xampp\\htdocs\\ROS\\latest-new.bac";
        
        $content = file_get_contents($p12File);
        openssl_pkcs12_read($content, $certs, $password);
        
        $body = $request->input('body');
        $method = $request->input('method');
        $endpoint = $request->input('endpoint');

        $certificate = $certs['cert'];
        $certificate = str_replace('-----BEGIN CERTIFICATE-----','', $certs['cert']);
        $certificate = str_replace('-----END CERTIFICATE-----','', $certificate);
        $certificate = str_replace(["\r", "\n"],'', $certificate);
        $certificate = trim($certificate);
        
       
        $now = new \DateTime('now', new \DateTimeZone('UTC'));
        $milliseconds = $now->format('u');
        $date = $now->format('Y-m-d\TH:i:s.') . substr($milliseconds, 0, 3) . 'Z';

        $digest = base64_encode(hash('sha512', $body, true));

        $headers = "(request-target) host date digest";	
        
        $signing_string = "(request-target): " . strtolower($method) . " " . $endpoint .  "\n";
        $signing_string .= "host: softwaretestnextversion.ros.ie\n";
        $signing_string .= "date: {$date}\n";
        $signing_string .= "digest: {$digest}";

        openssl_sign($signing_string, $signature, $certs['pkey'], $algo_rsa);
        
        $signature = base64_encode($signature);        
        $signature_header = "keyId=\"{$certificate}\",algorithm=\"{$algo_rsa}\",headers=\"{$headers}\",signature=\"{$signature}\"";

        $valid = openssl_verify($signing_string, base64_decode($signature), $certs['cert'], $algo_rsa);
        
        if(!$valid) dd('signature is not valid');
        
        $url = "https://softwaretestnextversion.ros.ie" . $endpoint;
        $method = 'POST';

        $response = $this->sendCurl($url, $method, $signature_header, $body, $date, $digest);
        
        return $response;
    }

    private function sendCurl($url, $method, $signature_header, $body, $date, $digest) {
        $headers = [
            'Content-Type: application/xml',
            'Date: ' . $date, 
            'Digest: ' . $digest,
            'Signature: ' . $signature_header, 
        ];

        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
        curl_setopt($ch, CURLOPT_VERBOSE, false);
        
        if($method === 'POST') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        
        $curlResponse = curl_exec($ch);
        $responseCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        return $curlResponse;
    }

    private function exportCurlCommandFromResponse($url, $method = 'GET', $headers = [], $data = null) {
        $cmd = 'curl';
    
        // Method and URL
        $cmd .= ' -X ' . strtoupper($method) . ' ' . escapeshellarg($url);
    
        // Headers
        foreach ($headers as $header) {
            $cmd .= ' -H ' . escapeshellarg($header);
        }
    
        // Data
        if ($data !== null) {
            $cmd .= ' -d ' . escapeshellarg($data);
        }
    
        return $cmd;
    }
}
