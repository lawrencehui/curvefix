resource "aws_s3_bucket_server_side_encryption_configuration" "b" {
  rule { apply_server_side_encryption_by_default { sse_algorithm = "AES256" } }
}
resource "aws_ecr_repository" "r" {
  encryption_configuration { encryption_type = "AES256" }
}
resource "tls_private_key" "k" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}
resource "aws_kms_key" "sign" {
  customer_master_key_spec = "ECC_NIST_P256"
}
