# Fixed test identities for the VM tests (never use them outside a test):
# - recovery words: the BIP39 vector for 32 zero bytes ("abandon" x23, "art");
# - device seeds: 32 bytes of 0x11 (node1) and 0x22 (node2).
# The root fingerprint and EndpointIds below were derived from them with `syncroh init` and
# `syncroh device key`.
{ lib }:
{
  root = "sha384:d5eb1cf51c860721be1b92216a36b82426e9523d2916475e9da85ab149695468710cd09f36ce647f8beaf39d6c10bfdb";
  words = lib.concatStringsSep " " (lib.replicate 23 "abandon" ++ [ "art" ]);
  devices = {
    node1 = {
      seed = "11";
      fingerprint = "sha384:4a4fa381cbddf49dec751575e2f15e905c02f43db19c0c5857a7a0e9a2c183b13fa892b9c3316467e379d76f3ec8c472";
      endpoint = "fb12149ec7bcb88a44f43ed1fbfdc1a44d470980f4f604bd2e210f40cb852f59";
    };
    node2 = {
      seed = "22";
      fingerprint = "sha384:78b4ff163ca4b4b9e39d40202d1957e23b24e353c477f02c0a3d165f31261281ad9753fa591b94a56c121e0bb34298f8";
      endpoint = "7194b63ac24a4b6df294cd08b640b849e07c10aaa93f2c07c6e06df55c206cdf";
    };
  };
}
