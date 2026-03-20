from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.topo import SingleSwitchTopo
from mininet.cli import CLI

topo = SingleSwitchTopo(k=3)

net = Mininet(topo=topo, controller=RemoteController)

net.start()

print("Network started")

CLI(net)

net.stop()
