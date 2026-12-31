// SPDX-License-Identifier: Apache-2.0
// The tests often run inside an agent, whose terminal AirLock refuses. person.test.ts checks that refusal itself.
import { afterAll } from 'vitest'
import { around } from '../src/person'
import { removeTempDirs } from './helpers'

around.agent = () => undefined
// Registered before those of the test file, so it runs after them.
afterAll(removeTempDirs)
