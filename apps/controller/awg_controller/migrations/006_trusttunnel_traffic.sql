-- Keep retired epochs so delayed observations cannot restart accounting.
CREATE TABLE tt_traffic_epochs (
    deployment_id uuid NOT NULL REFERENCES tt_deployments(id) ON DELETE CASCADE,
    runtime_epoch uuid NOT NULL,
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, runtime_epoch)
);
CREATE INDEX tt_traffic_latest ON tt_traffic_epochs (deployment_id, observed_at DESC);

CREATE TABLE tt_peer_traffic (
    peer_id uuid PRIMARY KEY REFERENCES tt_peers(id) ON DELETE CASCADE,
    runtime_epoch uuid NOT NULL,
    credential_generation integer NOT NULL,
    observed_at timestamptz NOT NULL,
    online boolean,
    last_activity_at timestamptz,
    rx_bytes numeric(20,0) NOT NULL,
    tx_bytes numeric(20,0) NOT NULL,
    rx_total numeric(30,0) NOT NULL,
    tx_total numeric(30,0) NOT NULL
);
INSERT INTO awg_schema_migrations(version) VALUES(6);
