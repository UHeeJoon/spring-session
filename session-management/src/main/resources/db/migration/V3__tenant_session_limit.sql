create table tenant_session_limit
(
    tenant_id            varchar(255) not null primary key,
    max_sessions         int not null,
    max_idle_seconds     int not null,
    max_duration_seconds int not null
);