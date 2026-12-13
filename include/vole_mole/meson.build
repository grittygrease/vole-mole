conf = configuration_data()
conf.set10('VOLE_MOLE_EM128S', get_option('em128s'))
conf.set10('VOLE_MOLE_RIVAIN_CIPHERPOW', get_option('rivain_cipherpow'))

vole_mole_config_hpp = configure_file(
  input : 'config.hpp.in',
  output : 'config.hpp',
  configuration : conf,
)
