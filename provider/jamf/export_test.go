// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package jamf

import (
	"testing"
	"time"
)

// SetFastRetry shortens the request retry delays for the duration of the
// test, for tests in package jamf_test.
func SetFastRetry(t *testing.T) {
	old := retryPolicy
	retryPolicy.BaseDelay = time.Millisecond
	retryPolicy.MaxDelay = 10 * time.Millisecond
	t.Cleanup(func() { retryPolicy = old })
}
