conf = configuration_data()
conf.set10('VOLE_MOLE_EM128S', get_option('em128s'))

vole_mole_config_hpp = configure_file(
  input : 'config.hpp.in',
  output : 'config.hpp',
  configuration : conf,
)
