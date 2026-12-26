// SPDX-License-Identifier: Apache-2.0
import { dispatch, usage, USAGE } from './main'

process.exitCode = (await dispatch(process.argv.slice(2))) ?? usage(USAGE)
