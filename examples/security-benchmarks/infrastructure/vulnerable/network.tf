resource "aws_security_group" "benchmark" {
  ingress {
    from_port = 0
    to_port = 65535
    cidr_blocks = ["0.0.0.0/0"]
  }
  publicly_accessible = true
  storage_encrypted = false
  actions = ["*"]
}
