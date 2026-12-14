-- name: ClaimPress :execrows
-- Records a press as handled; no row means it was already.
INSERT INTO channel_presses (channel, event_id, received_at) VALUES (@channel, @event_id, @now)
ON CONFLICT DO NOTHING;

-- name: ForgetPresses :exec
DELETE FROM channel_presses WHERE received_at < @before;
