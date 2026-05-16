using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace UKMODSIntegration
{
    public class MODSTokenService
    {
        public async Task<string> GetTokenAsync()
        {
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;

                string CLIENT_ID = "<<CLIENT_ID>>";
                string CLIENT_SECRET = "<<CLIENT_SECRET>>";

                string TOKEN_ENDPOINT_URL = "https://iam.phase2.scip.synanetics.cloud/token";

                // JWT signing private key PEM                
                string JWT_SIGNING_KEY_PATH =
                        @"C:\BKD\Samples\UKMODSIntegration\jwt_signing_key.pem";
                string JWT_SIGNING_KEY_PEM = File.ReadAllText(JWT_SIGNING_KEY_PATH);

                // mTLS certificate must contain CLIENT CERTIFICATE + PRIVATE KEY
                // In .NET Framework 4.8, use PFX/P12 instead of separate cert/key PEM files.
                // PFX/P12 file path
                string CLIENT_CERTIFICATE_PFX_PATH =
                    @"C:\BKD\Samples\UKMODSIntegration\client_certificate_cura_8JR19.pfx";

                string CLIENT_CERTIFICATE_PFX_PASSWORD = "<<PFX_PASSWORD>>";

                string signedAssertion = GenerateSignedJwtAssertion(
                    CLIENT_ID,
                    JWT_SIGNING_KEY_PEM
                );

                string basicCredentials = Convert.ToBase64String(
                    Encoding.ASCII.GetBytes(CLIENT_ID + ":" + CLIENT_SECRET)
                );

                var formData = new Dictionary<string, string>
                {
                    {
                        "grant_type",
                        "urn:ietf:params:oauth:grant-type:jwt-bearer"
                    },
                    {
                        "assertion",
                        signedAssertion
                    }
                };

                var clientCertificate = new X509Certificate2(
                    CLIENT_CERTIFICATE_PFX_PATH,
                    CLIENT_CERTIFICATE_PFX_PASSWORD,
                    X509KeyStorageFlags.MachineKeySet |
                    X509KeyStorageFlags.PersistKeySet |
                    X509KeyStorageFlags.Exportable
                );

                var handler = new HttpClientHandler();
                handler.ClientCertificateOptions = ClientCertificateOption.Manual;
                handler.ClientCertificates.Add(clientCertificate);

                using (var client = new HttpClient(handler))
                {
                    client.DefaultRequestHeaders.Accept.Add(
                        new MediaTypeWithQualityHeaderValue("application/json")
                    );

                    client.DefaultRequestHeaders.Authorization =
                        new AuthenticationHeaderValue("Basic", basicCredentials);

                    using (var content = new FormUrlEncodedContent(formData))
                    {
                        HttpResponseMessage response = await client.PostAsync(
                            TOKEN_ENDPOINT_URL,
                            content
                        );

                        string responseText = await response.Content.ReadAsStringAsync();

                        if (!response.IsSuccessStatusCode)
                        {
                            throw new Exception(
                                "Token request failed. Status: " +
                                response.StatusCode +
                                ", Response: " +
                                responseText
                            );
                        }

                        return responseText;
                    }
                }
            }
            catch (Exception ex)
            {
                if (ex.InnerException != null)
                {
                    string logMessage1 = $"{DateTime.Now}: {ex.InnerException.Message}{Environment.NewLine}{ex.InnerException.StackTrace}{Environment.NewLine}";
                    File.AppendAllText("error_log.txt", logMessage1);
                }
                string logMessage = $"{DateTime.Now}: {ex.Message}{Environment.NewLine}{ex.StackTrace}{Environment.NewLine}";
                File.AppendAllText("error_log.txt", logMessage);
                return null;
            }
        }

        private string GenerateSignedJwtAssertion(
            string clientId,
            string jwtSigningKeyPem)
        {
            try
            {
                long now = ToUnixTimeSeconds(DateTime.UtcNow);

                var payload = new JwtPayload
                {
                    { "iss", clientId },
                    { "scope", "fhir.*" },
                    { "aud", "IAM" },
                    { "sub", "yhcr-sos" },
                    { "ods", "8JR19" },
                    { "rsn", "1.1" },
                    {
                        "usr",
                        new Dictionary<string, object>
                        {
                            { "rol", "1" },
                            { "giv", "susuana" },
                            { "fam", "ocansey" },
                            { "org", "8JR19" },
                            {
                                "ids",
                                new object[]
                                {
                                    new Dictionary<string, object>
                                    {
                                        { "sys", "LCL:8JR19" },
                                        { "idc", "susuana.ocansey@cura.systems" }
                                    }
                                }
                            }
                        }
                    },
                    {
                        "pat",
                        new Dictionary<string, object>
                        {
                            { "fam", "Jinen" },
                            { "giv", "Amberley" },
                            { "nhs", "9449304920" },
                            { "dob", "1944-06-28" }
                        }
                    },
                    { "exp", now + 300 },
                    { "iat", now },
                    { "jti", Guid.NewGuid().ToString() }
                };

                RSA rsa = LoadRsaPrivateKeyFromPem(jwtSigningKeyPem);
                var securityKey = new RsaSecurityKey(rsa);
                var signingCredentials = new SigningCredentials(securityKey, SecurityAlgorithms.RsaSha256);

                var header = new JwtHeader(signingCredentials);
                var token = new JwtSecurityToken(header, payload);
                return new JwtSecurityTokenHandler().WriteToken(token);
            }
            catch (Exception ex)
            {
                if (ex.InnerException != null)
                {
                    string logMessage1 = $"{DateTime.Now}: {ex.InnerException.Message}{Environment.NewLine}{ex.InnerException.StackTrace}{Environment.NewLine}";
                    File.AppendAllText("error_log.txt", logMessage1);
                }
                string logMessage = $"{DateTime.Now}: {ex.Message}{Environment.NewLine}{ex.StackTrace}{Environment.NewLine}";
                File.AppendAllText("error_log.txt", logMessage);
                return null;
            }
        }

        private static long ToUnixTimeSeconds(DateTime utcDateTime)
        {
            DateTime unixStart = new DateTime(
                1970,
                1,
                1,
                0,
                0,
                0,
                DateTimeKind.Utc
            );

            return Convert.ToInt64(
                Math.Floor((utcDateTime.ToUniversalTime() - unixStart).TotalSeconds)
            );
        }

        private static RSA LoadRsaPrivateKeyFromPem(string pem)
        {
            try
            {
                using (TextReader reader = new StringReader(pem))
                {
                    PemReader pemReader = new PemReader(reader);
                    object pemObject = pemReader.ReadObject();

                    RsaPrivateCrtKeyParameters privateKey = null;

                    if (pemObject is AsymmetricCipherKeyPair keyPair)
                    {
                        privateKey = keyPair.Private as RsaPrivateCrtKeyParameters;
                    }
                    else if (pemObject is RsaPrivateCrtKeyParameters rsaPrivateKey)
                    {
                        privateKey = rsaPrivateKey;
                    }
                    else if (pemObject is AsymmetricKeyParameter asymmetricKey)
                    {
                        privateKey = asymmetricKey as RsaPrivateCrtKeyParameters;
                    }

                    if (privateKey == null)
                    {
                        throw new Exception(
                            "Invalid JWT signing key. Expected RSA private key. " +
                            "PEM must start with BEGIN PRIVATE KEY or BEGIN RSA PRIVATE KEY."
                        );
                    }

                    RSAParameters rsaParams = DotNetUtilities.ToRSAParameters(privateKey);

                    RSACryptoServiceProvider rsa = new RSACryptoServiceProvider();
                    rsa.ImportParameters(rsaParams);

                    return rsa;
                }
            }
            catch (Exception ex)
            {
                if (ex.InnerException != null)
                {
                    string logMessage1 = $"{DateTime.Now}: {ex.InnerException.Message}{Environment.NewLine}{ex.InnerException.StackTrace}{Environment.NewLine}";
                    File.AppendAllText("error_log.txt", logMessage1);
                }
                string logMessage = $"{DateTime.Now}: {ex.Message}{Environment.NewLine}{ex.StackTrace}{Environment.NewLine}";
                File.AppendAllText("error_log.txt", logMessage);
                return null;
            }
        }
    }
}
