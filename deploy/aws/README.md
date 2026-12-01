# AWS demo deployment

SentinelAuth now includes a CloudFormation starter stack for AWS. It provisions one Amazon Linux 2023 EC2 host, a public VPC subnet, an Elastic IP, an inbound web-only security group, encrypted EBS, and an EC2 role for Systems Manager and one Secrets Manager secret. The existing Compose stack keeps PostgreSQL and Redis on its private Docker network; Caddy provides HTTPS.

This is a single-instance portfolio demo. It has no multi-AZ failover, managed database, autoscaling, or disaster recovery. Do not use real company accounts or production credentials.

## Before deploying

1. Choose a region and a domain/subdomain you control.
2. In Secrets Manager in that region, create a secret with JSON fields `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, and `DEMO_PASSWORD`. Each must be a unique 32-character hexadecimal value. Copy its ARN.
3. Review EC2, EBS, data-transfer, public IPv4, and any other regional charges. The stack creates billable resources.
4. Deploy `sentinelauth-ec2.yaml` through CloudFormation with the secret ARN and a repository ref. The instance type defaults to `t3.small`; select only after checking regional prices.

The template opens only TCP 80 and 443. It does not open SSH. Use Systems Manager Session Manager with an authorized AWS identity to administer the host. The stack role can read only the secret ARN passed to it.

## Finish domain and HTTPS setup

After CloudFormation completes, point the chosen domain's `A` record at the `PublicIp` stack output. Connect to the instance using Systems Manager Session Manager and wait for `/opt/sentinelauth/.env` and the Docker packages to be ready. Replace `CHANGE_ME_DOMAIN` in `.env` with the real hostname in `PUBLIC_HOST`, `JWT_ISSUER`, and `CONSOLE_REDIRECT_URI`. Then start the application:

```sh
cd /opt/sentinelauth
sudo docker compose -f docker-compose.yml -f docker-compose.public.yml --profile maintenance up --build -d
```

Verify `https://your-domain/readyz` and `https://your-domain/.well-known/openid-configuration`. Caddy obtains a public TLS certificate once DNS resolves and ports 80/443 are reachable.

## Known limitations

The stack provisions the AWS host and prepares the app, but the domain is intentionally completed by an operator after the Elastic IP is known. It is not production-grade. For a more realistic enterprise architecture, migrate the API and console to ECS/Fargate across availability zones, PostgreSQL to RDS, Redis to ElastiCache, and add managed signing-key controls, alarms, tested backups, and a threat model. That design costs more and needs a separate build.
