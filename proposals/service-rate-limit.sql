CREATE TABLE sso_service_attempt_windows (
 bucket_key TEXT NOT NULL,
 window_start INTEGER NOT NULL CHECK(typeof(window_start)='integer' AND window_start>=0),
 attempts INTEGER NOT NULL CHECK(typeof(attempts)='integer' AND attempts BETWEEN 1 AND 1000000),
 PRIMARY KEY(bucket_key,window_start)
);
CREATE INDEX sso_service_attempt_window_expiry ON sso_service_attempt_windows(window_start);
