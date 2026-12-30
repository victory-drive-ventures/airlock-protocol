// SPDX-License-Identifier: Apache-2.0
// The tests often run inside an agent, whose terminal AirLock refuses. person.test.ts checks that refusal itself.
import { around } from '../src/person'

around.agent = () => undefined
