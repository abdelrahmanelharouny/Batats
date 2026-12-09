resource "aws_security_group" "benchmark" {
  ingress {
    from_port = 443
    to_port = 443
    cidr_blocks = ["10.20.0.0/16"]
  }
  publicly_accessible = false
  storage_encrypted = true
  actions = ["read"]
}
