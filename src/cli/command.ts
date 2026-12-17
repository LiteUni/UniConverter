import type { Options } from '../convert/options.ts'
import { command, Types } from 'clerc'
import { convertAction } from './action.ts'
import { GroupSpec } from './group-spec.ts'

export const convertCommand = command('convert <input...>', {
  description: 'Convert Clash and sing-box configurations into one sing-box config',
  args: { input: { description: 'Input files or http(s) URLs' } },
  flags: {
    output: { type: Types.String({ nonEmpty: true }), short: 'o', description: 'Output file path (default: stdout)' },
    outboundDomainresolverTag: {
      type: Types.String({ nonEmpty: true }),
      description: 'The name of the domain resolver, required for setting resolver strategy',
    },
    outboundEntryGeoDb: {
      type: Types.String({ nonEmpty: true }),
      description: "Path to a MaxMind Country mmdb; appends |IN-<CC> for each proxy's entry address",
    },
    outboundGroup: {
      type: GroupSpec,
      multiple: true,
      placeholder: '<tag=regex>',
      description: 'An extra proxy group as "tag=regex", matched against outbound tags; repeatable',
    },
    outboundNoUrltest: {
      type: Types.String({ nonEmpty: true }),
      multiple: true,
      delimiter: ',',
      description: 'Tag(s) to keep out of every URLTest group, selectable by hand only; repeatable or comma-separated',
    },
    outboundSelectorDefault: {
      type: Types.Integer(),
      description: 'Use the n-th outbound as the default in the selector outbound',
    },
    outboundSelectorTag: {
      type: Types.String({ nonEmpty: true }),
      multiple: true,
      delimiter: ',',
      description: 'The name(s) of the selector outbound(s); repeatable, or comma-separated',
    },
    variant: {
      type: Types.Enum('upstream', 'hiddify'),
      default: 'upstream',
      description: 'Target sing-box variant',
    },
  },
  run: async ({ args, flags }) => {
    // An empty selector tag list means emit no selector
    const tags = flags.outboundSelectorTag
    const options: Options = {
      variant: flags.variant,
      outbound: {
        domainresolver: { tag: flags.outboundDomainresolverTag },
        group: flags.outboundGroup,
        noUrltest: flags.outboundNoUrltest,
        selector: { default: flags.outboundSelectorDefault, tag: tags.length > 0 ? tags : undefined },
      },
    }
    await convertAction(args.input, flags.output, options, flags.outboundEntryGeoDb)
  },
})
