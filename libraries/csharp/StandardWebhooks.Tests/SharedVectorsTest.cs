using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json;
using StandardWebhooks.Exceptions;
using Xunit;

namespace StandardWebhooks.Tests
{
    public class SharedVectorsTests
    {
        private static JsonDocument LoadVectors()
        {
            var path = Path.Combine(AppContext.BaseDirectory, "vectors.json");
            return JsonDocument.Parse(File.ReadAllText(path));
        }

        private static WebHeaderCollection ReadHeaders(JsonElement values)
        {
            var headers = new WebHeaderCollection();
            foreach (var property in values.EnumerateObject())
            {
                headers.Set(property.Name, property.Value.GetString());
            }
            return headers;
        }

        private static WebhookAsymmetric CreateAsymmetricVerifier(JsonElement config)
        {
            var keys = config.GetProperty("public_keys").EnumerateArray()
                .Select(key => key.GetString())
                .ToArray();
            return new WebhookAsymmetric(config.GetProperty("endpoint_id").GetString(), keys);
        }

        [Fact]
        public void SharedSignatureVectorsMatch()
        {
            using (var document = LoadVectors())
            {
                var root = document.RootElement;
                Assert.Equal(1, root.GetProperty("schema_version").GetInt32());
                var now = DateTimeOffset.FromUnixTimeSeconds(root.GetProperty("now").GetInt64());

                foreach (var vector in root.GetProperty("cases").EnumerateArray())
                {
                    var id = vector.GetProperty("id").GetString();
                    var scheme = vector.GetProperty("scheme").GetString();
                    var config = vector.GetProperty("verifier");
                    var payload = vector.GetProperty("body").GetString();
                    var headers = ReadHeaders(vector.GetProperty("headers"));
                    var expected = vector.GetProperty("expect").GetString();

                    var error = Record.Exception(() =>
                    {
                        if (scheme == "v1")
                        {
                            new Webhook(config.GetProperty("secret").GetString())
                                .VerifyWithTimestamp(payload, headers, now);
                        }
                        else if (scheme == "v2a")
                        {
                            CreateAsymmetricVerifier(config).VerifyWithTimestamp(payload, headers, now);
                        }
                        else
                        {
                            throw new InvalidOperationException("Unknown signature scheme: " + scheme);
                        }
                    });

                    if (expected == "accept")
                    {
                        Assert.True(error == null, id + ": expected accept but got " + error);
                    }
                    else if (expected == "reject")
                    {
                        Assert.True(error is WebhookVerificationException, id + ": expected WebhookVerificationException but got " + error);
                    }
                    else
                    {
                        throw new InvalidOperationException("Unknown expected result: " + expected);
                    }
                }
            }
        }

        [Fact]
        public void SharedChallengeVectorsMatch()
        {
            using (var document = LoadVectors())
            {
                var root = document.RootElement;
                Assert.Equal(1, root.GetProperty("schema_version").GetInt32());

                foreach (var vector in root.GetProperty("challenges").EnumerateArray())
                {
                    var id = vector.GetProperty("id").GetString();
                    var scheme = vector.GetProperty("scheme").GetString();
                    var config = vector.GetProperty("verifier");
                    var challenge = vector.GetProperty("challenge").GetString();
                    var expected = vector.GetProperty("response").GetString();
                    string actual;

                    if (scheme == "v1")
                    {
                        actual = new Webhook(config.GetProperty("secret").GetString())
                            .EndpointVerificationResponse(challenge);
                    }
                    else if (scheme == "v2a")
                    {
                        actual = CreateAsymmetricVerifier(config).EndpointVerificationResponse(challenge);
                    }
                    else
                    {
                        throw new InvalidOperationException("Unknown signature scheme: " + scheme);
                    }

                    Assert.True(String.Equals(expected, actual, StringComparison.Ordinal), id + ": expected " + expected + " but got " + actual);
                }
            }
        }
    }
}
