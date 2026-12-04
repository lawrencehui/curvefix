# Route 53 DNSSEC key whose policy names the Route 53 DNSSEC service.
module "dnssec_kms" {
  source                   = "./kms-key"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  policy = jsonencode({
    Statement = [{ Principal = { Service = "dnssec-route53.amazonaws.com" } }]
  })
}

# Route 53 DNSSEC key found through the key-signing key that references it.
resource "aws_kms_key" "zone" {
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_route53_key_signing_key" "zone" {
  hosted_zone_id             = "Z123"
  key_management_service_arn = aws_kms_key.zone.arn
  name                       = "zone"
}

# Not used by Route 53: still yours to migrate.
resource "aws_kms_key" "zone_backup" {
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
}
